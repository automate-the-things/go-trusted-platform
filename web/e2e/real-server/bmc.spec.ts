import type { Page } from '@playwright/test';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The BMC page (row #2039) against the real server: every write control is
 * gated on the server's own GET /api/v1/capabilities answer, and the cards
 * show the server's refusal for a BMC profile the test daemon does not have:
 * power state, system info, sensors, web certificate, boot device, virtual
 * media (Mount ISO stays disabled), provision status and users, each read
 * through the SDK BMCService. The spec never powers, boots, mounts,
 * provisions, or creates or deletes a user; the two writes it sends, a
 * Replace certificate with placeholder text and a Restore factory
 * certificate, are refused by the server for the unknown profile.
 */

// A BMC profile ID the test daemon has no profile for.
const UNKNOWN_PROFILE_ID = '999999';

interface Capability {
  op: string;
  enabled?: boolean;
}

// The wait proves the page asked and gives its status, but the body is read
// again over the context's API request (same URL, same session cookie): the
// browser may already have dropped the page's response body, and r.json()
// then fails with "No resource with given identifier found".
function capabilitiesResponse(page: Page): Promise<{ ok: boolean; status: number; body: unknown }> {
  return page
    .waitForResponse(
      (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === '/api/v1/capabilities',
    )
    .then(async (r) => {
      const res = await page.context().request.get(r.url());
      return { ok: r.ok(), status: r.status(), body: await res.json() };
    });
}

async function openBMCPage(page: Page): Promise<Map<string, boolean>> {
  const answer = capabilitiesResponse(page);
  await page.goto('/devices/bmc');
  await expect(page.getByRole('heading', { name: 'BMC', exact: true })).toBeVisible();
  // The page asks for its capabilities only once a profile is entered, so the
  // fill comes first; capabilitiesResponse reads the body over the request context.
  await page.getByLabel('BMC profile ID').fill(UNKNOWN_PROFILE_ID);
  const r = await answer;
  expect(r.ok, `GET /api/v1/capabilities answered ${r.status}`).toBe(true);
  const payload = unwrapPayload<{ capabilities?: Capability[] }>(r.body);
  return new Map((payload.capabilities ?? []).map((c) => [c.op, c.enabled === true]));
}

test.describe('BMC page', () => {
  test('each write control is gated as the server answers its op', async ({ adminPage }) => {
    const enabled = await openBMCPage(adminPage);

    const controls = adminPage.locator('[data-capability-op]');
    await expect(controls.first()).toBeVisible();
    const count = await controls.count();
    expect(count, 'the BMC cards carry gated write controls').toBeGreaterThan(0);

    const ops = new Set<string>();
    for (let i = 0; i < count; i++) {
      const control = controls.nth(i);
      const op = await control.getAttribute('data-capability-op');
      expect(op, `control ${i} names its op`).toBeTruthy();
      ops.add(op as string);
      // An op the server leaves out of its answer is disabled.
      const want = enabled.get(op as string) === true;
      await expect(control, `${op} gate`).toHaveAttribute('data-capability-enabled', String(want));
    }

    for (const op of [
      'POST /api/v1/bmc/{profileID:[0-9]+}/power',
      'POST /api/v1/bmc/{profileID:[0-9]+}/boot-device',
      'POST /api/v1/bmc/{profileID:[0-9]+}/virtual-media',
      // Unmount renders only with media mounted; the component test covers its gate.
      'POST /api/v1/bmc/{profileID:[0-9]+}/provision',
    ]) {
      expect(ops.has(op), `a control is gated on ${op}`).toBe(true);
    }
  });

  test('the power state shows the server refusal for an unknown profile', async ({ adminPage }) => {
    await openBMCPage(adminPage);
    await expect(adminPage.getByTestId('bmc-power-state')).toContainText('Power state unavailable:');
  });

  test('every read card shows the server refusal for an unknown profile', async ({ adminPage }) => {
    await openBMCPage(adminPage);

    await expect(adminPage.getByTestId('bmc-system-card')).toContainText('System info unavailable:');
    await expect(adminPage.getByTestId('bmc-sensors-card')).toContainText('Sensors unavailable:');
    await expect(adminPage.getByText('Web certificate unavailable:')).toBeVisible();
    await expect(adminPage.getByTestId('bmc-boot-current')).toContainText('unknown');
    await expect(adminPage.getByTestId('bmc-media-status')).toContainText('Virtual media status unavailable');
    await expect(adminPage.getByTestId('bmc-provision-status')).toContainText('No provision:');

    // With the media status unknown the mount stays disabled, even with a URL.
    await adminPage.getByLabel('ISO URL', { exact: true }).fill('https://images.example/os.iso');
    await expect(adminPage.getByRole('button', { name: 'Mount ISO' })).toBeDisabled();
  });

  test('the users card shows the server refusal for an unknown profile', async ({ adminPage }) => {
    const enabled = await openBMCPage(adminPage);

    // Every op the users card gates is one the server answers for.
    for (const op of [
      'GET /api/v1/bmc/{profileID:[0-9]+}/users',
      'POST /api/v1/bmc/{profileID:[0-9]+}/users',
      'DELETE /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}',
      'PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/password',
      'PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/privilege',
      'POST /api/v1/bmc/{profileID:[0-9]+}/users/{slot}/enable',
      'POST /api/v1/bmc/{profileID:[0-9]+}/users/{slot}/disable',
    ]) {
      expect(enabled.has(op), `GET /api/v1/capabilities answers ${op}`).toBe(true);
    }

    // The list read is refused for a profile the daemon does not have: the
    // card shows the refusal, never a spinner. No user is created or deleted.
    const listOp = 'GET /api/v1/bmc/{profileID:[0-9]+}/users';
    if (enabled.get(listOp) === true) {
      await expect(adminPage.getByRole('alert').filter({ hasText: 'Users unavailable:' })).toBeVisible();
    } else {
      await expect(adminPage.getByTestId('bmc-users-status')).toContainText('Users list not fetched:');
    }
    await expect(adminPage.getByText('Reading users')).toHaveCount(0);
    await expect(adminPage.getByTestId('bmc-users')).toHaveCount(0);
    // Enable and Disable live on a listed user's row: with no row there is
    // none to click, so nothing is enabled or disabled.
    await expect(adminPage.getByRole('button', { name: 'Enable', exact: true })).toHaveCount(0);
    await expect(adminPage.getByRole('button', { name: 'Disable', exact: true })).toHaveCount(0);
  });

  test('Enroll BMC is gated and refused for an unknown profile', async ({ adminPage }) => {
    const enabled = await openBMCPage(adminPage);

    // #2040: the enrollment pins the BMC certificate on the named device or
    // the device enrolled at the BMC host, or is refused; it sits behind the gate.
    const enrollOp = 'POST /api/v1/bmc/{profileID:[0-9]+}/enroll';
    expect(enabled.has(enrollOp), `GET /api/v1/capabilities answers ${enrollOp}`).toBe(true);
    const enroll = adminPage.getByRole('button', { name: 'Enroll BMC', exact: true });
    await expect(enroll).toHaveAttribute('data-capability-op', enrollOp);
    if (enabled.get(enrollOp) !== true) {
      await expect(enroll).toBeDisabled();
      return;
    }
    await expect(enroll).toBeEnabled();
    adminPage.once('dialog', (dialog) => void dialog.accept());
    await enroll.click();
    await expect(adminPage.getByTestId('bmc-enroll-error')).toContainText('Enrollment refused:');
    await expect(adminPage.getByTestId('bmc-enroll-result')).toHaveCount(0);
  });

  test('Restore factory certificate is gated and refused for an unknown profile', async ({ adminPage }) => {
    const enabled = await openBMCPage(adminPage);

    // #2040: the restore pins the restored certificate on the profile's
    // enrolled device or is refused, so the card offers it behind the gate.
    const restoreOp = 'POST /api/v1/bmc/{profileID:[0-9]+}/cert/restore';
    expect(enabled.has(restoreOp), `GET /api/v1/capabilities answers ${restoreOp}`).toBe(true);
    const restore = adminPage.getByRole('button', { name: 'Restore factory certificate', exact: true });
    await expect(restore).toHaveAttribute('data-capability-op', restoreOp);
    if (enabled.get(restoreOp) !== true) {
      await expect(restore).toBeDisabled();
      return;
    }
    await expect(restore).toBeEnabled();
    adminPage.once('dialog', (dialog) => void dialog.accept());
    await restore.click();
    await expect(adminPage.getByTestId('bmc-restore-error')).toContainText('Restore refused:');
    await expect(adminPage.getByTestId('bmc-restore-result')).toHaveCount(0);
  });

  test('Replace certificate is gated and refused for an unknown profile', async ({ adminPage }) => {
    const enabled = await openBMCPage(adminPage);

    // #2040: the replace runs the trust transition or is refused, so the card
    // offers it, gated on the server's own capability answer.
    const replaceOp = 'PUT /api/v1/bmc/{profileID:[0-9]+}/cert';
    expect(enabled.has(replaceOp), `GET /api/v1/capabilities answers ${replaceOp}`).toBe(true);
    const replace = adminPage.getByRole('button', { name: 'Replace certificate', exact: true });
    await expect(replace).toHaveAttribute('data-capability-op', replaceOp);
    await expect(replace).toBeDisabled();

    // Placeholder text, not a certificate: the server refuses it for a
    // profile it does not have, and no BMC trust moves.
    await adminPage.getByLabel('Certificate PEM', { exact: true }).fill('not-a-certificate');
    await adminPage.getByLabel('Private key PEM', { exact: true }).fill('not-a-key');
    if (enabled.get(replaceOp) !== true) {
      await expect(replace).toBeDisabled();
      return;
    }
    await expect(replace).toBeEnabled();
    await replace.click();
    await expect(adminPage.getByTestId('bmc-cert-replace-error')).toContainText('Replace refused:');
    await expect(adminPage.getByTestId('bmc-cert-replaced')).toHaveCount(0);
  });
});
