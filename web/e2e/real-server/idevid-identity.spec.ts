import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The IDevID identity page at /devices/idevid/identity against the real
 * platformd (#2055, epic #1665): HasIDevID, GetDeviceAttributes,
 * InstallIDevIDCertificate, FlushTransientContexts, ActivateCredential and
 * CreateLDevID.
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself, or with the server's capabilities
 * listing read through the SDK. "IDevID identity writes" performs the writes
 * on the test daemon's TPM simulator (Tenant ruling 16:35Z on #2055): Flush
 * transient contexts, Install certificate (the certificate the daemon holds,
 * or a text with no PEM certificate when it holds none), Activate credential
 * (a forged challenge the TPM refuses) and Create LDevID, each asserted on
 * the server's last answer.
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

// assertWithheld clicks a closed control and checks the page sent nothing.
async function assertWithheld(page: Page, control: Locator, sent: string[], route: string): Promise<void> {
  await control.click({ force: true });
  await page.waitForLoadState('networkidle');
  expect(sent).not.toContain(route);
}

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

// expectOutcome checks the page against the server's answer: no action error
// on a 2xx, the operation's own "<title> failed" line otherwise.
async function expectOutcome(page: Page, answer: Response, title: string): Promise<void> {
  const refusal = page.getByTestId('identity-action-error');
  if (answer.ok()) {
    await expect(refusal).toHaveCount(0);
  } else {
    await expect(refusal).toContainText(`${title} failed`);
  }
}

test.describe('IDevID identity writes', () => {
  test('Flush, Install certificate, Activate credential and Create LDevID follow the server', async ({
    adminPage,
    sdk,
  }) => {
    test.setTimeout(240_000);
    const caps = await serverCapabilities(sdk);
    const enabled = (op: string) => caps.find((c) => c.op === op);
    adminPage.on('dialog', (d) => void d.accept());
    const sent = idevidRequests(adminPage);
    await adminPage.goto(PAGE);

    // Flush transient contexts: FlushTransientContexts, after the confirm dialog.
    const flush = adminPage.getByRole('button', { name: 'Flush transient contexts', exact: true });
    if (await assertGate(flush, enabled('POST /api/v1/idevid/flush'))) {
      const answers = idevidAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/flush$/);
      const answer = await clickWrite(adminPage, flush, answers, 'POST /idevid/flush');
      await expectOutcome(adminPage, answer, 'FlushTransientContexts');
      if (answer.ok()) {
        const body = unwrapPayload<{ flushedCount?: number }>(await answer.json());
        await expect(adminPage.getByTestId('flushed-count')).toHaveText(
          `Flushed ${body.flushedCount ?? 0} transient contexts`,
        );
      }
    } else {
      await assertWithheld(adminPage, flush, sent, 'POST /api/v1/idevid/flush');
    }

    // Install certificate: the IDevID certificate the daemon holds goes back;
    // with none held, a text with no PEM certificate must be refused.
    const held = await sdk.idevid.getIDevIDCertificate();
    const heldPem = held.success ? (held.data?.certificate?.pem ?? '').trim() : '';
    const install = adminPage.getByRole('button', { name: 'Install certificate', exact: true });
    await adminPage.getByLabel('IDevID certificate (PEM)').fill(heldPem || 'not a PEM certificate');
    if (await assertGate(install, enabled('POST /api/v1/idevid/certificate'))) {
      const answers = idevidAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/certificate$/);
      const answer = await clickWrite(adminPage, install, answers, 'POST /idevid/certificate');
      await expectOutcome(adminPage, answer, 'InstallIDevIDCertificate');
      if (!heldPem) expect(answer.ok(), 'a text with no PEM certificate is refused').toBeFalsy();
      if (heldPem && answer.ok()) {
        const back = await sdk.idevid.getIDevIDCertificate();
        expect(back.success, 'the installed IDevID certificate reads back').toBeTruthy();
        expect((back.data?.certificate?.pem ?? '').trim()).toBe(heldPem);
      }
    } else {
      await assertWithheld(adminPage, install, sent, 'POST /api/v1/idevid/certificate');
    }

    // Activate credential: a challenge no TPM made cannot be activated, so the
    // TPM's refusal reaches the page.
    const activate = adminPage.getByRole('button', { name: 'Activate credential', exact: true });
    await adminPage.getByLabel('Credential blob (base64)').fill('AAECAwQFBgcICQoLDA0ODw==');
    await adminPage.getByLabel('Encrypted secret (base64)').fill('EBESExQVFhcYGRobHB0eHw==');
    if (await assertGate(activate, enabled('POST /api/v1/idevid/activate-credential'))) {
      const answers = idevidAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/activate-credential$/);
      const answer = await clickWrite(adminPage, activate, answers, 'POST /idevid/activate-credential');
      expect(answer.ok(), 'a forged credential challenge is refused').toBeFalsy();
      await expectOutcome(adminPage, answer, 'ActivateCredential');
      await expect(adminPage.getByTestId('decrypted-secret')).toHaveCount(0);
    } else {
      await assertWithheld(adminPage, activate, sent, 'POST /api/v1/idevid/activate-credential');
    }

    // Create LDevID: CreateLDevID creates the key and the platform CA issues its
    // certificate, or the server refuses (no proven IDevID, no CA).
    const commonName = `e2e-ldevid-${Date.now()}`;
    const create = adminPage.getByRole('button', { name: 'Create LDevID', exact: true });
    await adminPage.getByLabel('LDevID common name').fill(commonName);
    if (await assertGate(create, enabled('POST /api/v1/idevid/ldevid'))) {
      const answers = idevidAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/ldevid$/);
      const answer = await clickWrite(adminPage, create, answers, 'POST /idevid/ldevid');
      await expectOutcome(adminPage, answer, 'CreateLDevID');
      const issued = adminPage.getByTestId('ldevid-certificate');
      if (answer.ok()) {
        const body = unwrapPayload<{ certificate?: { subjectCn?: string; serialNumber?: string } }>(
          await answer.json(),
        );
        await expect(issued).toBeVisible();
        await expect(issued).toContainText(body.certificate?.subjectCn ?? '');
        await expect(issued).toContainText(body.certificate?.serialNumber ?? '');
      } else {
        await expect(issued).toHaveCount(0);
      }
    } else {
      await assertWithheld(adminPage, create, sent, 'POST /api/v1/idevid/ldevid');
    }
  });
});
