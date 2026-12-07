import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { pemFromWire, unwrapPayload } from './fixtures/wire';

/**
 * The IDevID identity page at /devices/idevid/identity against the real
 * platformd (#2055, epic #1665): HasIDevID, GetDeviceAttributes,
 * InstallIDevIDCertificate, FlushTransientContexts, ActivateCredential and
 * CreateLDevID.
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself, or with the server's capabilities
 * listing read through the SDK. "IDevID identity writes" performs the writes
 * on the test daemon's TPM simulator (Tenant ruling 16:35Z on #2055) as the
 * admin: Flush transient contexts (accepted), Install certificate (a text
 * with no PEM certificate refused; the certificate the SDK read before it
 * accepted and read back), Activate credential (a forged challenge, refused)
 * and Create LDevID (accepted when the SDK read an IDevID certificate,
 * refused as not enrolled when there was none). Each step asserts that one
 * outcome, never "success or refusal".
 *
 * The SDK client retries 5xx answers, so a refusal is asserted on what the
 * page shows after its last answer, not on the first 5xx.
 */

const PAGE = '/devices/idevid/identity';

const OPS = [
  'GET /api/v1/idevid/exists',
  'GET /api/v1/idevid/attributes',
  'POST /api/v1/idevid/certificate',
  'POST /api/v1/idevid/flush',
  'POST /api/v1/idevid/activate-credential',
  'POST /api/v1/idevid/ldevid',
] as const;

/** The buttons the page gates, each with the op its Gated wrapper names. */
const CONTROLS: ReadonlyArray<{ name: string; op: (typeof OPS)[number] }> = [
  { name: 'Refresh', op: 'GET /api/v1/idevid/exists' },
  { name: 'Install certificate', op: 'POST /api/v1/idevid/certificate' },
  { name: 'Flush transient contexts', op: 'POST /api/v1/idevid/flush' },
  { name: 'Activate credential', op: 'POST /api/v1/idevid/activate-credential' },
  { name: 'Create LDevID', op: 'POST /api/v1/idevid/ldevid' },
];

/** The TCG device attributes the page lists, by their wire names. */
const ATTRIBUTE_KEYS = [
  'tpmManufacturer',
  'tpmModel',
  'tpmVersion',
  'platformManufacturer',
  'platformModel',
  'platformVersion',
  'platformSerial',
] as const;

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

/** Records every request the page sends under /api/v1/idevid. */
function idevidRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/idevid/')) sent.push(`${r.method()} ${path}`);
  });
  return sent;
}

/** Records every answer to the page's own method request on a path matching path. */
function idevidAnswers(page: Page, method: string, path: RegExp): Response[] {
  const answers: Response[] = [];
  page.on('response', (r) => {
    if (r.request().method() === method && path.test(new URL(r.url()).pathname)) answers.push(r);
  });
  return answers;
}

test.describe('IDevID identity page access', () => {
  test('redirects the identity page to login when not authenticated', async ({ page }) => {
    await page.goto(PAGE);
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('IDevID identity page capability gates', () => {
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

test.describe('IDevID presence', () => {
  test('shows what GET /idevid/exists answered, or its refusal', async ({ adminPage, sdk }) => {
    const caps = await serverCapabilities(sdk);
    const sent = idevidRequests(adminPage);
    const answers = idevidAnswers(adminPage, 'GET', /^\/api\/v1\/idevid\/exists$/);
    await adminPage.goto(PAGE);

    const refresh = adminPage.getByRole('button', { name: 'Refresh', exact: true });
    if (!(await assertGate(refresh, caps.find((c) => c.op === 'GET /api/v1/idevid/exists')))) {
      await adminPage.waitForLoadState('networkidle');
      expect(sent).not.toContain('GET /api/v1/idevid/exists');
      return;
    }

    const status = adminPage.getByTestId('idevid-status');
    const refusal = adminPage.getByTestId('idevid-error');
    await expect(status.or(refusal).first()).toBeVisible({ timeout: 60_000 });
    await adminPage.waitForLoadState('networkidle');

    const last = answers.at(-1);
    expect(last, 'the page asked GET /idevid/exists').toBeDefined();
    if (last?.ok()) {
      const answer = unwrapPayload<{ exists?: boolean }>(await last.json());
      await expect(status).toHaveText(answer.exists === true ? 'IDevID present' : 'No IDevID');
    } else {
      await expect(refusal).toContainText('HasIDevID failed');
    }
  });
});

test.describe('TCG device attributes', () => {
  test('shows what GET /idevid/attributes answered, or its refusal', async ({ adminPage, sdk }) => {
    const caps = await serverCapabilities(sdk);
    const sent = idevidRequests(adminPage);
    const answers = idevidAnswers(adminPage, 'GET', /^\/api\/v1\/idevid\/attributes$/);
    await adminPage.goto(PAGE);

    const cap = caps.find((c) => c.op === 'GET /api/v1/idevid/attributes');
    if (cap?.enabled !== true) {
      await adminPage.waitForLoadState('networkidle');
      expect(sent).not.toContain('GET /api/v1/idevid/attributes');
      await expect(adminPage.getByTestId('attr-tpmManufacturer')).toHaveCount(0);
      return;
    }

    const first = adminPage.getByTestId('attr-tpmManufacturer');
    const refusal = adminPage.getByTestId('attributes-error');
    await expect(first.or(refusal).first()).toBeVisible({ timeout: 60_000 });
    await adminPage.waitForLoadState('networkidle');

    const last = answers.at(-1);
    expect(last, 'the page asked GET /idevid/attributes').toBeDefined();
    if (last?.ok()) {
      const answer = unwrapPayload<{ attributes?: Record<string, string | undefined> }>(await last.json());
      for (const key of ATTRIBUTE_KEYS) {
        await expect(adminPage.getByTestId(`attr-${key}`)).toHaveText(answer.attributes?.[key] ?? '');
      }
    } else {
      await expect(refusal).toContainText('GetDeviceAttributes failed');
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
  await expect(page.getByTestId('identity-action-error')).toHaveCount(0);
}

// expectRefused asserts the server refused the write and the page shows the
// operation's own "<title> failed" line.
async function expectRefused(page: Page, answer: Response, title: string): Promise<void> {
  expect(answer.ok(), `${title} is refused (HTTP ${answer.status()})`).toBe(false);
  await expect(page.getByTestId('identity-action-error')).toContainText(`${title} failed`);
}

// expectOffered asserts the test daemon offers a write to the admin: its
// TPM simulator backs every IDevIDService route (platformd.test.yaml).
async function expectOffered(control: Locator, cap: ServerCapability | undefined, op: string): Promise<void> {
  expect(await assertGate(control, cap), `${op} is enabled on the test daemon`).toBe(true);
}

test.describe('IDevID identity writes', () => {
  // The caller is the admin, whom every IDevIDService route admits; each
  // step asserts the one outcome the daemon's handler gives that caller in
  // the state read through the SDK before the step (never the page's answer).
  test('Flush, Install certificate, Activate credential and Create LDevID give the admin their one outcome', async ({
    adminPage,
    sdk,
  }) => {
    test.setTimeout(240_000);
    const caps = await serverCapabilities(sdk);
    const cap = (op: string) => caps.find((c) => c.op === op);
    adminPage.on('dialog', (d) => void d.accept());
    await adminPage.goto(PAGE);

    // Flush transient contexts: FlushTransientContexts is accepted and the
    // page shows the count the server answered.
    const flush = adminPage.getByRole('button', { name: 'Flush transient contexts', exact: true });
    await expectOffered(flush, cap('POST /api/v1/idevid/flush'), 'POST /api/v1/idevid/flush');
    const flushed = await clickWrite(
      adminPage,
      flush,
      idevidAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/flush$/),
      'POST /idevid/flush',
    );
    await expectAccepted(adminPage, flushed, 'FlushTransientContexts');
    const flushBody = unwrapPayload<{ flushedCount?: number }>(await flushed.json());
    await expect(adminPage.getByTestId('flushed-count')).toHaveText(
      `Flushed ${flushBody.flushedCount ?? 0} transient contexts`,
    );

    // The IDevID certificate the daemon holds now: it decides the Install
    // and Create LDevID outcomes below.
    const held = await sdk.idevid.getIDevIDCertificate();
    // GetIDevIDCertificate's `pem` is a proto bytes field, base64 on the wire:
    // typed into the form undecoded, it reached the daemon as base64 text and
    // InstallIDevIDCertificate refused it (400, "invalid certificate PEM
    // format", CI at f876888e). Decoded, it is the PEM the daemon holds.
    const heldPem = held.success ? pemFromWire(held.data?.certificate?.pem) : '';

    // Install certificate, a text with no PEM certificate:
    // InstallIDevIDCertificate refuses it (InvalidArgument) whatever is held.
    const install = adminPage.getByRole('button', { name: 'Install certificate', exact: true });
    const installAnswers = idevidAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/certificate$/);
    await adminPage.getByLabel('IDevID certificate (PEM)').fill('not a PEM certificate');
    await expectOffered(install, cap('POST /api/v1/idevid/certificate'), 'POST /api/v1/idevid/certificate');
    const garbage = await clickWrite(adminPage, install, installAnswers, 'POST /idevid/certificate');
    await expectRefused(adminPage, garbage, 'InstallIDevIDCertificate');

    // Install certificate, the held certificate: accepted and it reads back
    // identical. With none held, the daemon had none to put back.
    if (heldPem) {
      await adminPage.getByLabel('IDevID certificate (PEM)').fill(heldPem);
      const restored = await clickWrite(adminPage, install, installAnswers, 'POST /idevid/certificate');
      await expectAccepted(adminPage, restored, 'InstallIDevIDCertificate');
      const back = await sdk.idevid.getIDevIDCertificate();
      expect(back.success, 'the installed IDevID certificate reads back').toBe(true);
      expect(pemFromWire(back.data?.certificate?.pem)).toBe(heldPem);
    }

    // Activate credential: a challenge no TPM made cannot be activated, so
    // the TPM refuses it and no secret shows.
    const activate = adminPage.getByRole('button', { name: 'Activate credential', exact: true });
    await adminPage.getByLabel('Credential blob (base64)').fill('AAECAwQFBgcICQoLDA0ODw==');
    await adminPage.getByLabel('Encrypted secret (base64)').fill('EBESExQVFhcYGRobHB0eHw==');
    await expectOffered(activate, cap('POST /api/v1/idevid/activate-credential'), 'POST /api/v1/idevid/activate-credential');
    const activated = await clickWrite(
      adminPage,
      activate,
      idevidAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/activate-credential$/),
      'POST /idevid/activate-credential',
    );
    await expectRefused(adminPage, activated, 'ActivateCredential');
    await expect(adminPage.getByTestId('decrypted-secret')).toHaveCount(0);

    // Create LDevID: CreateLDevID needs a proven IDevID. With an IDevID
    // certificate held, the key is created and the platform CA issues its
    // certificate, shown with the subject and serial the server answered;
    // with none held the daemon refuses (FailedPrecondition, not enrolled).
    const commonName = `e2e-ldevid-${Date.now()}`;
    const create = adminPage.getByRole('button', { name: 'Create LDevID', exact: true });
    await adminPage.getByLabel('LDevID common name').fill(commonName);
    await expectOffered(create, cap('POST /api/v1/idevid/ldevid'), 'POST /api/v1/idevid/ldevid');
    const created = await clickWrite(
      adminPage,
      create,
      idevidAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/ldevid$/),
      'POST /idevid/ldevid',
    );
    const issued = adminPage.getByTestId('ldevid-certificate');
    if (heldPem) {
      await expectAccepted(adminPage, created, 'CreateLDevID');
      const body = unwrapPayload<{ certificate?: { subjectCn?: string; serialNumber?: string } }>(
        await created.json(),
      );
      await expect(issued).toBeVisible();
      await expect(issued).toContainText(body.certificate?.subjectCn ?? '');
      await expect(issued).toContainText(body.certificate?.serialNumber ?? '');
    } else {
      await expectRefused(adminPage, created, 'CreateLDevID');
      await expect(issued).toHaveCount(0);
    }
  });
});