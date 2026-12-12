import type { Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/*
 * The PXE page on /networking/pxe against the real server (#2062, UI epic
 * #1665 slice 25). The real-server test daemon has no PXE section (plan Q2),
 * so on it the spec proves the not-available state, or the capability gate of
 * every control; the device flow (register, authorize, quarantine, retry,
 * details and events, remove, all through the UI) runs only on a server that
 * offers PXE. No page.route mocks.
 */

// The capability op strings of web/src/components/features/pxe/ops.ts
// (e2e does not import from src).
const OPS = {
  start: 'POST /api/v1/pxe/start',
  stop: 'POST /api/v1/pxe/stop',
  register: 'POST /api/v1/pxe/devices',
  getDevice: 'GET /api/v1/pxe/devices/{id}',
  getByMAC: 'GET /api/v1/pxe/devices/mac/{mac}',
  remove: 'DELETE /api/v1/pxe/devices/{id}',
  updateState: 'PUT /api/v1/pxe/devices/{id}/state',
  setEnrolled: 'POST /api/v1/pxe/devices/{id}/enrolled',
  authorize: 'POST /api/v1/pxe/devices/{id}/authorize',
  quarantine: 'POST /api/v1/pxe/devices/{id}/quarantine',
  retry: 'POST /api/v1/pxe/devices/{id}/retry',
  events: 'GET /api/v1/pxe/devices/{id}/events',
} as const;

const DEVICES_PATH = '/api/v1/pxe/devices';
/**
 * A locally administered MAC (02: prefix, so it names no real machine) that
 * is fresh for each test, so a run never collides with a device another run
 * left, and its cleanup removes only what it registered itself.
 */
function testMAC(): string {
  const bytes = Array.from({ length: 5 }, () =>
    Math.floor(Math.random() * 256)
      .toString(16)
      .padStart(2, '0'),
  );
  return ['02', ...bytes].join(':');
}

/**
 * The server's legal path from DISCOVERED to AUTHORIZING
 * (pkg/compute/pxe ValidTransitions); authorize is legal only from there.
 */
const TO_ENROLLING = ['BOOTING', 'INSTALLING', 'INSTALL_COMPLETE', 'ENROLLING'] as const;

/** Registers the device through the UI and returns the ID the server gave it. */
/** The switch port the lifecycle tests register their devices on. */
const E2E_PORT_ID = 'e2e-pxe-port';

async function registerThroughUI(page: Page, mac: string): Promise<string> {
  await page.getByRole('button', { name: 'Register Device' }).click();
  await page.getByLabel('MAC Address *').fill(mac);
  // Register stays disabled until both the MAC and the Port ID are set
  // (Codex review 6207453965).
  await page.getByLabel('Port ID *').fill(E2E_PORT_ID);
  const registered = page.waitForResponse(
    (r) => r.request().method() === 'POST' && new URL(r.url()).pathname === DEVICES_PATH,
  );
  await page.getByRole('button', { name: 'Register', exact: true }).click();
  const res = await registered;
  expect(res.ok()).toBe(true);
  const body = unwrapPayload<{ device?: { id?: string } }>(await res.json());
  const id = body.device?.id ?? '';
  expect(id).not.toBe('');
  return id;
}

/** Removes the device this test registered, by its ID, and nothing else. */
async function removeCreated(sdk: PlatformClient, id: string): Promise<void> {
  if (id) await sdk.pxe.removeDevice(id).catch(() => null);
}
const NOT_OFFERED = 'not offered by this server';

interface Capability {
  enabled: boolean;
  reason: string;
}

/** The server's answers for the page's ops from its capabilities list. */
async function pxeCapabilities(sdk: PlatformClient): Promise<Record<string, Capability>> {
  const res = await sdk.capabilities.list();
  if (!res.success || !res.data) {
    throw new Error(`capabilities list failed: ${JSON.stringify(res.error)}`);
  }
  const out: Record<string, Capability> = {};
  for (const op of Object.values(OPS)) {
    const entry = res.data.capabilities.find((c) => c.op === op);
    out[op] = entry ? { enabled: entry.enabled, reason: entry.reason ?? '' } : { enabled: false, reason: NOT_OFFERED };
  }
  return out;
}

function devicesResponse(page: Page): Promise<Response> {
  return page.waitForResponse((r) => r.request().method() === 'GET' && new URL(r.url()).pathname === DEVICES_PATH);
}

/** The next answer to method on a PXE path ending with suffix. */
function writeResponse(page: Page, method: string, suffix: string): Promise<Response> {
  return page.waitForResponse(
    (r) =>
      r.request().method() === method &&
      new URL(r.url()).pathname.startsWith(DEVICES_PATH) &&
      new URL(r.url()).pathname.endsWith(suffix),
  );
}

/** Opens the page; false when the node does not serve the PXE reads. */
async function openPXEPage(page: Page): Promise<boolean> {
  const devices = devicesResponse(page);
  await page.goto('/networking/pxe');
  const r = await devices;
  // The page settles in one of three states (page.tsx): the device table
  // when every PXE read is served ("All Devices" card title); the
  // not-available state (`pxeUnavailable || readOff`, test id
  // pxe-unavailable) on a 503, a capabilities list that offers no PXE
  // route, or a read gated off; and the error state (`if (error)`, test id
  // pxe-error, "Error Loading PXE Boot") on any other refused read.
  const table = page.getByText('All Devices', { exact: true });
  const notServed = page.getByTestId('pxe-unavailable').or(page.getByTestId('pxe-error'));
  await expect(table.or(notServed).first()).toBeVisible();
  if (!(await table.isVisible())) {
    await expect(table).toHaveCount(0);
    return false;
  }
  return r.ok();
}

/**
 * A button follows its op's capability: data-capability-enabled matches the
 * server's answer, and a withheld one is disabled with the reason as its title.
 */
async function expectGate(page: Page, name: string, cap: Capability): Promise<void> {
  const button = page.getByRole('button', { name });
  await expect(button).toHaveAttribute('data-capability-enabled', String(cap.enabled));
  if (!cap.enabled) {
    await expect(button).toBeDisabled();
    if (cap.reason && cap.reason !== NOT_OFFERED) await expect(button).toHaveAttribute('title', cap.reason);
  }
}

/** A write that answered: either it succeeded, or the page shows the server's refusal. */
async function expectAnswered(page: Page, r: Response): Promise<void> {
  if (r.ok()) return;
  const body = (await r.json().catch(() => ({}))) as { error?: unknown };
  const text = typeof body.error === 'string' ? body.error : '';
  if (text) await expect(page.getByText(text).first()).toBeVisible();
}

test.describe('PXE page (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/networking/pxe');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('shows PXE as not available, or every control follows the capability gate', async ({ adminPage, sdk }) => {
    const caps = await pxeCapabilities(sdk);
    if (!(await openPXEPage(adminPage))) return;

    await expectGate(adminPage, 'Register Device', caps[OPS.register]);
    await expectGate(adminPage, 'Find by MAC', caps[OPS.getByMAC]);
    await expectGate(adminPage, 'Start service', caps[OPS.start]);
    await expectGate(adminPage, 'Stop service', caps[OPS.stop]);
  });

  test('registers, authorizes, quarantines, retries, inspects and removes a device', async ({ adminPage, sdk }) => {
    const caps = await pxeCapabilities(sdk);
    const flowOps = [
      OPS.register,
      OPS.getDevice,
      OPS.updateState,
      OPS.setEnrolled,
      OPS.authorize,
      OPS.quarantine,
      OPS.retry,
      OPS.remove,
      OPS.events,
    ];
    const withheld = flowOps.filter((op) => !caps[op].enabled);
    test.skip(
      withheld.length > 0,
      `the server does not offer PXE (${withheld.join(', ')}): the real-server test daemon has no PXE section (plan Q2)`,
    );
    test.skip(!(await openPXEPage(adminPage)), 'the node does not serve the PXE reads');

    const mac = testMAC();
    let id = '';
    try {
      id = await registerThroughUI(adminPage, mac);

      // Walk the device along the server's legal transitions to ENROLLING.
      // The server reserves ENROLLED for SetDeviceEnrolled, which records the
      // certificate serial, so the device is enrolled through the dialog's
      // Mark enrolled control and only then moved on to AUTHORIZING, the one
      // state authorize is allowed from.
      for (const state of TO_ENROLLING) {
        const moved = await sdk.pxe.updateState({ deviceId: id, state, reason: `e2e ${state}` });
        expect(moved.success, `DISCOVERED..${state}: ${JSON.stringify(moved.error)}`).toBe(true);
      }
      await adminPage.reload();
      await adminPage.getByRole('button', { name: `Details ${mac}` }).click();
      const enrollDialog = adminPage.getByRole('dialog');
      await expect(enrollDialog.getByTestId('pxe-device-fields')).toContainText('ENROLLING');
      await enrollDialog.getByLabel('Certificate serial').fill('0e2e');
      await enrollDialog.getByRole('button', { name: 'Mark enrolled' }).click();
      const enrolled = writeResponse(adminPage, 'POST', '/enrolled');
      await enrollDialog.getByRole('button', { name: 'Confirm' }).click();
      expect((await enrolled).ok()).toBe(true);
      await expect(enrollDialog.getByTestId('pxe-device-fields')).toContainText('ENROLLED');
      await adminPage.keyboard.press('Escape');

      const toAuthorizing = await sdk.pxe.updateState({ deviceId: id, state: 'AUTHORIZING', reason: 'e2e AUTHORIZING' });
      expect(toAuthorizing.success, `ENROLLED..AUTHORIZING: ${JSON.stringify(toAuthorizing.error)}`).toBe(true);
      await adminPage.reload();

      // Authorize waits for a target VLAN typed into the confirmation dialog.
      const authorize = adminPage.getByRole('button', { name: `Authorize ${mac}` });
      await expect(authorize).toBeVisible();
      await authorize.click();
      const authorizeDialog = adminPage.getByRole('dialog');
      await expect(authorizeDialog).toContainText(`Authorize device ${mac}?`);
      await authorizeDialog.getByLabel('Target VLAN *').fill('100');
      const authorized = writeResponse(adminPage, 'POST', '/authorize');
      await authorizeDialog.getByRole('button', { name: 'Authorize', exact: true }).click();
      expect((await authorized).ok()).toBe(true);
      await expect(authorizeDialog).toBeHidden();

      // AUTHORIZED -> QUARANTINED, with the reason typed into the dialog.
      await adminPage.getByRole('button', { name: `Quarantine ${mac}` }).click();
      const confirm = adminPage.getByRole('dialog');
      await expect(confirm).toContainText(`Quarantine device ${mac}?`);
      await confirm.getByLabel('Reason *').fill('e2e quarantine');
      const quarantined = writeResponse(adminPage, 'POST', '/quarantine');
      await confirm.getByRole('button', { name: 'Quarantine' }).click();
      expect((await quarantined).ok()).toBe(true);

      // QUARANTINED -> DISCOVERED.
      const retried = writeResponse(adminPage, 'POST', '/retry');
      await adminPage.getByRole('button', { name: `Retry ${mac}` }).click();
      expect((await retried).ok()).toBe(true);

      // Details: the device and its events.
      const events = writeResponse(adminPage, 'GET', '/events');
      await adminPage.getByRole('button', { name: `Details ${mac}` }).click();
      const details = adminPage.getByRole('dialog');
      await expect(details.getByTestId('pxe-device-fields')).toContainText(mac);
      expect((await events).ok()).toBe(true);
      await expect(details.getByTestId('pxe-device-events')).toBeVisible();
      await adminPage.keyboard.press('Escape');

      // Remove after the confirm; the row leaves the list.
      await adminPage.getByRole('button', { name: `Remove ${mac}` }).click();
      const removeDialog = adminPage.getByRole('dialog');
      await expect(removeDialog).toContainText(`Remove device ${mac}?`);
      const removed = adminPage.waitForResponse(
        (r) => r.request().method() === 'DELETE' && new URL(r.url()).pathname === `${DEVICES_PATH}/${id}`,
      );
      await removeDialog.getByRole('button', { name: 'Remove' }).click();
      expect((await removed).ok()).toBe(true);
      id = '';
      await expect(adminPage.getByRole('button', { name: `Authorize ${mac}` })).toHaveCount(0);
    } finally {
      // Leave no test device behind when a step failed before Remove.
      await removeCreated(sdk, id);
    }
  });

  test('shows the server refusing an illegal authorize and retry', async ({ adminPage, sdk }) => {
    const caps = await pxeCapabilities(sdk);
    const flowOps = [OPS.register, OPS.authorize, OPS.retry, OPS.remove];
    const withheld = flowOps.filter((op) => !caps[op].enabled);
    test.skip(
      withheld.length > 0,
      `the server does not offer PXE (${withheld.join(', ')}): the real-server test daemon has no PXE section (plan Q2)`,
    );
    test.skip(!(await openPXEPage(adminPage)), 'the node does not serve the PXE reads');

    const mac = testMAC();
    let id = '';
    try {
      id = await registerThroughUI(adminPage, mac);

      // DISCOVERED -> AUTHORIZED is not a legal transition: the server
      // refuses, the dialog stays open and the page shows the server's message.
      await adminPage.getByRole('button', { name: `Authorize ${mac}` }).click();
      const authorizeDialog = adminPage.getByRole('dialog');
      await expect(authorizeDialog).toContainText(`Authorize device ${mac}?`);
      await authorizeDialog.getByLabel('Target VLAN *').fill('100');
      const authorized = writeResponse(adminPage, 'POST', '/authorize');
      await authorizeDialog.getByRole('button', { name: 'Authorize', exact: true }).click();
      const refusedAuthorize = await authorized;
      expect(refusedAuthorize.ok()).toBe(false);
      await expectAnswered(adminPage, refusedAuthorize);
      await expect(authorizeDialog).toBeVisible();
      await adminPage.keyboard.press('Escape');

      // DISCOVERED -> DISCOVERED (retry) is refused too, and shown.
      const retried = writeResponse(adminPage, 'POST', '/retry');
      await adminPage.getByRole('button', { name: `Retry ${mac}` }).click();
      const refusedRetry = await retried;
      expect(refusedRetry.ok()).toBe(false);
      await expectAnswered(adminPage, refusedRetry);
    } finally {
      await removeCreated(sdk, id);
    }
  });
});

/** Waits for the page's own GET on exactly this path. */
function apiResponse(page: Page, path: string): Promise<Response> {
  return page.waitForResponse(
    (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === path,
  );
}

test.describe('PXE page', () => {
  test('the PXE page shows what the server answers for its devices', async ({ adminPage }) => {
    const devicesRes = apiResponse(adminPage, '/api/v1/pxe/devices');
    const statusRes = apiResponse(adminPage, '/api/v1/pxe/status');
    await adminPage.goto('/networking/pxe');
    const devices = await devicesRes;
    const status = await statusRes;

    if (devices.ok() && status.ok()) {
      const body = unwrapPayload<{ devices?: Array<{ macAddress: string }> }>(await devices.json());
      const listed = body.devices ?? [];
      await expect(adminPage.getByText('All Devices', { exact: true })).toBeVisible();
      // The All Devices table is the page's last table.
      const rows = adminPage.getByRole('table').last().locator('tbody tr');
      if (listed.length === 0) {
        await expect(rows).toHaveCount(1);
        await expect(rows.first()).toContainText('No devices found');
      } else {
        await expect(rows).toHaveCount(listed.length);
        for (const device of listed) {
          await expect(rows.filter({ hasText: device.macAddress })).toHaveCount(1);
        }
      }
    } else {
      // A refused read: the service-unavailable state (503) or the error state.
      await expect(
        adminPage.getByText(/not configured on this node|Error Loading PXE Boot/).first(),
      ).toBeVisible();
      await expect(adminPage.getByText('All Devices', { exact: true })).toHaveCount(0);
    }
  });
});

test.describe('PXE device page', () => {
  test('the PXE device page gates its controls on the server\'s capabilities', async ({
    adminPage,
    sdk,
  }) => {
    const res = await sdk.capabilities.list();
    expect(res.success, JSON.stringify(res.error)).toBeTruthy();
    const listed = new Map((res.data?.capabilities ?? []).map((c) => [c.op, c]));

    await adminPage.goto('/networking/pxe/devices/02:00:00:00:00:01');
    // Start and Stop stay pending until the MAC lookup settles; the SDK
    // retries a 503 for several seconds first. Assert the settled page, not
    // the transient buttons (Codex review 6207453965).
    const notConfigured = adminPage.getByTestId('pxe-not-configured');
    const settled = notConfigured
      .or(adminPage.locator('p[role="alert"]'))
      .or(adminPage.getByTestId('pxe-device'))
      .or(adminPage.getByTestId('pxe-device-unavailable'));
    await expect(settled.first()).toBeVisible({ timeout: 20000 });
    if (await notConfigured.isVisible()) {
      // The structured SERVICE_NOT_CONFIGURED 503: no PXE control at all.
      await expect(adminPage.getByRole('button', { name: 'Start PXE service', exact: true })).toHaveCount(0);
      await expect(adminPage.getByRole('button', { name: 'Stop PXE service', exact: true })).toHaveCount(0);
      return;
    }
    for (const [name, op] of [
      ['Start PXE service', 'POST /api/v1/pxe/start'],
      ['Stop PXE service', 'POST /api/v1/pxe/stop'],
    ] as const) {
      const button = adminPage.getByRole('button', { name, exact: true });
      const cap = listed.get(op);
      const enabled = cap?.enabled === true;
      await expect(button).toHaveAttribute('data-capability-op', op);
      await expect(button).toHaveAttribute('data-capability-enabled', enabled ? 'true' : 'false');
      if (!enabled) {
        await expect(button).toBeDisabled();
        await expect(button).toHaveAttribute('title', cap ? (cap.reason ?? '') : NOT_OFFERED);
      } else {
        await expect(button).toBeEnabled();
      }
    }
  });
});
