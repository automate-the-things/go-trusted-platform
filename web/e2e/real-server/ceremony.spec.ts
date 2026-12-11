import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/**
 * Bootstrap ceremony page against the real platformd (#2042, epic #1665).
 *
 * No mocked routes: every assertion compares the page with what the server
 * lists or answered the page's own request. The console login carries no
 * ceremony scopes (the local JWT middleware is not a ScopeAuthorizer), so the
 * capabilities listing holds Init, Status, ClaimCertBegin, ClaimCertComplete
 * and SignCSR off with "not-configured: platform-token", and the page holds
 * each control off with that reason; docs/ui/coverage-matrix.md marks the
 * same five gated-off. Claim-share is held off for its own reason (no TLS
 * identity on the console route).
 */

/** Waits for the page's own request with this method and path, and returns its response. */
function apiResponse(page: Page, method: string, path: string): Promise<Response> {
  return page.waitForResponse(
    (r) => r.request().method() === method && new URL(r.url()).pathname === path,
  );
}

/** The card whose title is exactly `title`. */
function card(page: Page, title: string): Locator {
  return page.locator('div.bg-card').filter({ has: page.getByText(title, { exact: true }) });
}

/**
 * The capability reason every scoped ceremony route carries on the console:
 * the local JWT middleware is not a ScopeAuthorizer, so the router records
 * each ceremony route unavailable with "platform-token" (router.go
 * ceremonyRoutes) and buildCapabilities lists it as not-configured with that
 * name. Gated renders the listing's reason as the control's title verbatim.
 */
const NO_CEREMONY_SCOPES_REASON = 'not-configured: platform-token';

/** The five ceremony ops the console login is held off from (coverage-matrix.md). */
const SCOPED_CEREMONY_OPS = [
  'POST /api/v1/ceremony/init',
  'GET /api/v1/ceremony/status',
  'POST /api/v1/ceremony/claim-cert/begin',
  'POST /api/v1/ceremony/claim-cert/complete',
  'POST /api/v1/ceremony/sign-csr',
];

interface CapabilityEntry {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** The daemon's own capabilities listing, read through the SDK. */
async function capabilityList(sdk: PlatformClient): Promise<CapabilityEntry[]> {
  const res = await sdk.capabilities.list();
  expect(res.success, `capabilities.list: ${JSON.stringify(res.error)}`).toBeTruthy();
  return res.data?.capabilities ?? [];
}

/** Asserts the listing holds `op` off with the no-ceremony-scopes reason. */
function expectListedOff(caps: CapabilityEntry[], op: string): void {
  const found = caps.find((c) => c.op === op);
  expect(found, `the capabilities list has no entry for ${op}`).toBeDefined();
  expect(found!.enabled, `${op} is offered`).toBe(false);
  expect(found!.reason, `${op} reason`).toBe(NO_CEREMONY_SCOPES_REASON);
}

/**
 * Asserts a Gated ceremony button is held off exactly: disabled, marked
 * data-capability-enabled="false", and titled with the listing's reason.
 */
async function expectGatedOff(button: Locator, op: string): Promise<void> {
  await expect(button).toHaveAttribute('data-capability-op', op);
  await expect(button).toHaveAttribute('data-capability-enabled', 'false');
  await expect(button).toBeDisabled();
  await expect(button).toHaveAttribute('title', NO_CEREMONY_SCOPES_REASON);
}

const placeholderCsr = [
  '-----BEGIN CERTIFICATE REQUEST-----',
  'TEST',
  '-----END CERTIFICATE REQUEST-----',
].join('\n');

test.describe('Bootstrap ceremony against the real platformd', () => {
  test('the sidebar links the ceremony page', async ({ adminPage }) => {
    await adminPage.goto('/dashboard');
    // The Platform group starts collapsed off its own pages; open it first.
    await adminPage.getByRole('button', { name: 'Platform', exact: true }).click();
    await adminPage.getByRole('link', { name: 'Bootstrap Ceremony' }).click();
    await expect(adminPage).toHaveURL(/\/platform\/ceremony\/?$/);
    await expect(adminPage.getByRole('heading', { name: 'Bootstrap ceremony' })).toBeVisible();
  });

  test('the listing holds every scoped ceremony op off: no ceremony scopes', async ({ sdk }) => {
    const caps = await capabilityList(sdk);
    for (const op of SCOPED_CEREMONY_OPS) {
      expectListedOff(caps, op);
    }
  });

  test('the status card shows the server refused the status read', async ({ adminPage }) => {
    // GET /status is listed off (no ceremony scopes): the route fails closed,
    // and the card says so rather than showing a state.
    const answered = apiResponse(adminPage, 'GET', '/api/v1/ceremony/status');
    await adminPage.goto('/platform/ceremony');
    const r = await answered;
    expect(r.ok(), `/api/v1/ceremony/status answered ${r.status()}`).toBeFalsy();
    await expect(card(adminPage, 'Ceremony status').getByRole('alert')).toContainText(
      'Ceremony status unavailable:',
    );
  });

  test('Init is gated off: no ceremony scopes', async ({ adminPage }) => {
    await adminPage.goto('/platform/ceremony');
    await expectGatedOff(
      card(adminPage, 'Initialize ceremony').getByRole('button', { name: 'Initialize', exact: true }),
      'POST /api/v1/ceremony/init',
    );
  });

  test('claim-cert is gated off: no ceremony scopes', async ({ adminPage }) => {
    await adminPage.goto('/platform/ceremony');
    const claim = card(adminPage, 'Claim officer certificate');
    await claim.locator('#claim-cert-username').fill('nobody@example.com');

    await expectGatedOff(
      claim.getByRole('button', { name: 'Request challenge' }),
      'POST /api/v1/ceremony/claim-cert/begin',
    );
    // Complete renders only after a begin answered; the listing test above
    // holds POST /claim-cert/complete off with the same reason.
  });

  test('claim-share is gated off: no TLS identity on the console route', async ({
    adminPage,
  }) => {
    // The console route carries no TLS identity until go-quicbaas re-exports
    // WithTLSState, so the server lists claim-share as off and the card holds
    // Request challenge off with that reason.
    await adminPage.goto('/platform/ceremony');
    const claim = card(adminPage, 'Claim key share');
    await claim.locator('#claim-share-username').fill('nobody@example.com');

    const request = claim.getByRole('button', { name: 'Request challenge' });
    await expect(request).toBeDisabled();
    await expect(request).toHaveAttribute('data-integration-gap', 'true');
    await expect(request).toHaveAttribute('title', /WithTLSState/);
  });

  test('Sign CSR is gated off: no ceremony scopes', async ({ adminPage }) => {
    await adminPage.goto('/platform/ceremony');
    const sign = card(adminPage, 'Sign officer CSR');
    await sign.locator('#ceremony-sign-username').fill('nobody@example.com');
    await sign.locator('#ceremony-sign-so-pin').fill('00000000');
    await sign.locator('#ceremony-sign-csr').fill(placeholderCsr);

    await expectGatedOff(
      sign.getByRole('button', { name: 'Sign CSR' }),
      'POST /api/v1/ceremony/sign-csr',
    );
  });
});
