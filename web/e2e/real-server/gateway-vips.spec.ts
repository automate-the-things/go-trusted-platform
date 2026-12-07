import type { Page, Request, Response } from '@playwright/test';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * Gateway VIPs, LB/NAT64 status and perf counters (#2052, ruling 972).
 *
 * These specs run on the real-server harness against its own platformd (no
 * api-mock), with an admin session the server issues through its WebAuthn
 * flow; without that session they fail, never skip. Each control follows
 * GET /api/v1/capabilities.
 *
 * The load balancer, NAT64 translator and perf probes live in gatewayd and
 * reach platformd over its datapath socket (`gateway_datapath_socket`); perf
 * can also run on a local OVS when SDN is enabled. The real-server platformd
 * (platformd.test.yaml) has neither, so the router lists every
 * /sdn/gateway/{lb,nat64,perf} route as `not-configured: gateway-lb`,
 * `gateway-nat64` or `gateway-perf` and answers it 503 (#2703 Codex).
 *
 * The routes also admit only a scoped system-tenant admin credential, which
 * the console's sign-in cannot carry yet (row #1990), so the console holds
 * every gateway control off with that gap as its reason, whatever the server
 * lists (#2703 review). Each read stays unsent with the gap on screen, and
 * each control is disabled with the gap as its title.
 * docs/ui/coverage-matrix.md marks these operations gated-off for both.
 */

// The gateway routes mount under /sdn/gateway (pkg/webservice/v1/rest/gateway
// lb.go, nat64.go, perf.go; v1/testdata/routes.golden), and the cards gate on
// those same ops.
const GATEWAY = '/api/v1/sdn/gateway';
const VIPS_PATH = `${GATEWAY}/lb/vips`;
const LB_STATUS_PATH = `${GATEWAY}/lb/status`;
const NAT64_STATUS_PATH = `${GATEWAY}/nat64/status`;
const DATAPATH_PATH = `${GATEWAY}/perf/datapath`;
const CONNTRACK_PATH = `${GATEWAY}/perf/conntrack`;
const CAPABILITIES_PATH = '/api/v1/capabilities';

const LIST_OP = `GET ${VIPS_PATH}`;
const ADD_OP = `POST ${VIPS_PATH}`;
const LB_STATUS_OP = `GET ${LB_STATUS_PATH}`;
const NAT64_STATUS_OP = `GET ${NAT64_STATUS_PATH}`;
const DATAPATH_OP = `GET ${DATAPATH_PATH}`;
const CONNTRACK_OP = `GET ${CONNTRACK_PATH}`;

/** The capability reason of a backend the router found missing (pkg/webservice/v1/capabilities.go). */
const notConfigured = (service: string) => `not-configured: ${service}`;

/** The console's reason for holding every gateway control off (web/src/components/features/networking/gateway-console-gate.ts). */
const CONSOLE_GAP =
  "the console's sign-in cannot yet carry the scoped system-tenant credential this gateway route requires (#1990)";

interface Capability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** isGet matches one GET of exactly `path` (query string allowed). */
function isGet(r: Request, path: string): boolean {
  return r.method() === 'GET' && new URL(r.url()).pathname === path;
}

/** answerOf waits for the page's own GET of `path`. */
function answerOf(page: Page, path: string): Promise<Response> {
  return page.waitForResponse((r) => isGet(r.request(), path));
}

/** capabilitiesOf reads the capability answer the page itself received. */
async function capabilitiesOf(res: Response): Promise<Map<string, Capability>> {
  expect(res.status()).toBe(200);
  const payload = unwrapPayload<{ capabilities?: Capability[] }>(await res.json());
  return new Map((payload.capabilities ?? []).map((c) => [c.op, c]));
}

/** expectNotConfigured checks the server lists `op` disabled for the missing `service`. */
function expectNotConfigured(caps: Map<string, Capability>, op: string, service: string) {
  const cap = caps.get(op);
  expect(cap, `${op} is in the capabilities`).toBeDefined();
  expect(cap?.enabled, `${op} is listed disabled`).toBe(false);
  expect(cap?.reason).toBe(notConfigured(service));
}

/** expectDisabled checks a control carries `op` and is held off with the console gap. */
async function expectDisabled(page: Page, testId: string, op: string) {
  const control = page.getByTestId(testId);
  await expect(control).toHaveAttribute('data-capability-op', op);
  await expect(control).toHaveAttribute('data-capability-enabled', 'false');
  await expect(control).toHaveAttribute('data-integration-gap', 'true');
  await expect(control).toBeDisabled();
  await expect(control).toHaveAttribute('title', CONSOLE_GAP);
}

/** openGateway loads the gateway page, recording every request, and returns the page's capabilities. */
async function openGateway(page: Page, requests: Request[]): Promise<Map<string, Capability>> {
  page.on('request', (r) => requests.push(r));
  const [capsRes] = await Promise.all([answerOf(page, CAPABILITIES_PATH), page.goto('/networking/gateway')]);
  return capabilitiesOf(capsRes);
}

/** gatewayCalls are the recorded requests to the LB, NAT64 and perf routes. */
function gatewayCalls(requests: Request[]): Request[] {
  return requests.filter((r) => /^\/api\/v1\/sdn\/gateway\/(lb|nat64|perf)\//.test(new URL(r.url()).pathname));
}

test.describe('Gateway VIPs, LB/NAT64 status and perf counters (real server)', () => {
  test('the VIP card shows the list not configured and sends no LB call', async ({ adminPage }) => {
    const requests: Request[] = [];
    const caps = await openGateway(adminPage, requests);
    expectNotConfigured(caps, LIST_OP, 'gateway-lb');

    await expect(adminPage.getByTestId('vips-card')).toBeVisible();
    await expect(adminPage.getByTestId('vips-admin-only')).toHaveCount(0);
    const unavailable = adminPage.getByTestId('vips-list-unavailable');
    await expect(unavailable).toBeVisible();
    await expect(unavailable).toContainText(CONSOLE_GAP);
    await expect(adminPage.getByTestId('vips-list-error')).toHaveCount(0);

    await adminPage.waitForLoadState('networkidle');
    expect(requests.filter((r) => isGet(r, VIPS_PATH))).toHaveLength(0);
  });

  test('the LB and NAT64 cards show their status reads not configured', async ({ adminPage }) => {
    const requests: Request[] = [];
    const caps = await openGateway(adminPage, requests);

    const card = adminPage.getByTestId('lb-nat64-status-card');
    await expect(card).toBeVisible();
    for (const [op, service, name] of [
      [LB_STATUS_OP, 'gateway-lb', 'lb-status'],
      [NAT64_STATUS_OP, 'gateway-nat64', 'nat64-status'],
    ] as const) {
      expectNotConfigured(caps, op, service);
      const unavailable = card.getByTestId(`${name}-unavailable`);
      await expect(unavailable).toBeVisible();
      await expect(unavailable).toContainText(CONSOLE_GAP);
      await expect(card.getByTestId(`${name}-error`)).toHaveCount(0);
      await expectDisabled(adminPage, `${name}-refresh`, op);
    }

    await adminPage.waitForLoadState('networkidle');
    expect(requests.filter((r) => isGet(r, LB_STATUS_PATH) || isGet(r, NAT64_STATUS_PATH))).toHaveLength(0);
  });

  test('the perf counter reads are disabled not configured', async ({ adminPage }) => {
    const requests: Request[] = [];
    const caps = await openGateway(adminPage, requests);

    await expect(adminPage.getByTestId('perf-counters-card')).toBeVisible();
    await expect(adminPage.getByTestId('perf-counters-admin-only')).toHaveCount(0);
    for (const [op, load] of [
      [DATAPATH_OP, 'perf-datapath-load'],
      [CONNTRACK_OP, 'perf-conntrack-load'],
    ] as const) {
      expectNotConfigured(caps, op, 'gateway-perf');
      await expectDisabled(adminPage, load, op);
    }
    await expect(adminPage.getByTestId('perf-datapath-result')).toHaveCount(0);
    await expect(adminPage.getByTestId('perf-conntrack-result')).toHaveCount(0);

    await adminPage.waitForLoadState('networkidle');
    expect(requests.filter((r) => isGet(r, DATAPATH_PATH) || isGet(r, CONNTRACK_PATH))).toHaveLength(0);
  });

  test('AddVIP is disabled not configured and no LB write is sent', async ({ adminPage }) => {
    const requests: Request[] = [];
    const caps = await openGateway(adminPage, requests);
    expectNotConfigured(caps, ADD_OP, 'gateway-lb');

    await expect(adminPage.getByTestId('vips-card')).toBeVisible();
    await expectDisabled(adminPage, 'vip-add', ADD_OP);

    await adminPage.waitForLoadState('networkidle');
    expect(gatewayCalls(requests)).toHaveLength(0);
  });
});
