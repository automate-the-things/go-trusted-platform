import { test, expect, Page, Route, Request } from '@playwright/test';
import { createTenantOwnerSession } from './fixtures/auth-setup';
import { mockTenantApi } from './fixtures/api-mock';

/**
 * VPN E2E tests (#1680): every VPN control-plane operation driven through
 * /networking/vpn against a stateful mock of the /api/v1/vpn routes.
 */

interface MockPeer {
  tenantId: string;
  deviceId: string;
  zones: string[];
  enrolledAtUnix: string;
}

interface MockPolicy {
  tenantId: string;
  name: string;
  module: string;
  updatedAtUnix: string;
}

interface RecordedCall {
  method: string;
  path: string;
  query: Record<string, string>;
  body: unknown;
}

interface VPNMockState {
  peers: MockPeer[];
  policies: MockPolicy[];
  /** The module GetPosturePolicy returns, by name; defaults to the listed module */
  storedModules: Record<string, string>;
  calls: RecordedCall[];
}

const NOW = '1767225600';

function gatewayStatus() {
  return {
    gatewayId: 'gw-edge-1',
    reportedAtUnix: NOW,
    reporting: true,
    running: true,
    admissions: '12',
    refusals: '3',
    lastRefusal: 'posture: disk not encrypted',
    enrolledPeers: 2,
    leasesByDataPlane: { masque: 1 },
    leases: [
      {
        id: 'lease-1',
        tenantId: 'tenant-a',
        deviceId: 'laptop-01',
        address: 'lease-addr-laptop-01',
        dataPlane: 'masque',
        zones: ['management'],
        issuedAtUnix: NOW,
        expiresAtUnix: NOW,
        renewals: 0,
      },
    ],
    posturePolicyErrors: ['tenant-a/broken: rego_parse_error'],
    rejectedPeers: [{ tenantId: 'tenant-a', deviceId: 'rogue-09', reason: 'not enrolled' }],
    revocations: {},
    postureViolations: {},
    reattest: null,
  };
}

async function fulfillJSON(route: Route, body: unknown, status = 200): Promise<void> {
  await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

async function mockVPNApi(page: Page, init: Partial<VPNMockState> = {}): Promise<VPNMockState> {
  const state: VPNMockState = {
    peers: init.peers ?? [
      { tenantId: 'tenant-a', deviceId: 'laptop-01', zones: ['management'], enrolledAtUnix: NOW },
      { tenantId: 'tenant-a', deviceId: 'phone-02', zones: [], enrolledAtUnix: NOW },
    ],
    policies: init.policies ?? [
      { tenantId: 'tenant-a', name: 'disk-encryption', module: 'package vpn.posture\n', updatedAtUnix: NOW },
    ],
    storedModules: init.storedModules ?? {},
    calls: [],
  };

  await page.route('**/api/v1/vpn/**', async (route: Route, request: Request) => {
    const url = new URL(request.url());
    const path = url.pathname.replace(/\/+$/, '').replace(/^.*\/api\/v1\/vpn/, '');
    const query = Object.fromEntries(url.searchParams.entries());
    const method = request.method();
    let body: unknown = null;
    const raw = request.postData();
    if (raw) {
      body = JSON.parse(raw);
    }
    state.calls.push({ method, path, query, body });

    if (path === '/status' && method === 'GET') {
      return fulfillJSON(route, { gateways: [gatewayStatus()] });
    }
    if (path === '/peers' && method === 'GET') {
      return fulfillJSON(route, { peers: state.peers });
    }
    if (path === '/peers' && method === 'POST') {
      const req = body as { tenantId: string; deviceId: string; zones?: string[] };
      const peer: MockPeer = {
        tenantId: req.tenantId,
        deviceId: req.deviceId,
        zones: req.zones ?? [],
        enrolledAtUnix: NOW,
      };
      state.peers = [
        ...state.peers.filter((p) => !(p.tenantId === peer.tenantId && p.deviceId === peer.deviceId)),
        peer,
      ];
      return fulfillJSON(route, { peer });
    }
    const peerMatch = path.match(/^\/peers\/([^/]+)$/);
    if (peerMatch && method === 'DELETE') {
      const deviceId = decodeURIComponent(peerMatch[1]);
      state.peers = state.peers.filter((p) => !(p.tenantId === query.tenant_id && p.deviceId === deviceId));
      return fulfillJSON(route, {});
    }
    if (path === '/posture-policies' && method === 'GET') {
      return fulfillJSON(route, { policies: state.policies });
    }
    const policyMatch = path.match(/^\/posture-policies\/([^/]+)$/);
    if (policyMatch) {
      const name = decodeURIComponent(policyMatch[1]);
      if (method === 'GET') {
        const policy = state.policies.find((p) => p.tenantId === query.tenant_id && p.name === name);
        if (!policy) {
          return fulfillJSON(route, { message: 'not found', code: 'NOT_FOUND' }, 404);
        }
        return fulfillJSON(route, {
          policy: { ...policy, module: state.storedModules[name] ?? policy.module },
        });
      }
      if (method === 'PUT') {
        const req = body as { tenantId: string; module: string };
        const policy: MockPolicy = { tenantId: req.tenantId, name, module: req.module, updatedAtUnix: NOW };
        state.policies = [
          ...state.policies.filter((p) => !(p.tenantId === policy.tenantId && p.name === name)),
          policy,
        ];
        return fulfillJSON(route, { policy });
      }
      if (method === 'DELETE') {
        state.policies = state.policies.filter((p) => !(p.tenantId === query.tenant_id && p.name === name));
        return fulfillJSON(route, {});
      }
    }
    return fulfillJSON(route, { message: `unmocked ${method} ${path}`, code: 'UNMOCKED' }, 500);
  });

  return state;
}

function callsTo(state: VPNMockState, method: string, path: string): RecordedCall[] {
  return state.calls.filter((c) => c.method === method && c.path === path);
}

async function openVPNPage(page: Page, init: Partial<VPNMockState> = {}): Promise<VPNMockState> {
  await createTenantOwnerSession(page.context());
  await mockTenantApi(page);
  const state = await mockVPNApi(page, init);
  await page.goto('/networking/vpn');
  await expect(page.getByRole('heading', { name: 'VPN', exact: true })).toBeVisible();
  return state;
}

// Every other mocked case runs in real-server/vpn.spec.ts. This one stays:
// the harness runs no gateway that reports leases, refusals, rejected peers
// or posture policy errors (a gap for the route audit).
test.describe('VPN peers and posture policies', () => {
  test('shows the status card', async ({ page }) => {
    const state = await openVPNPage(page);

    await expect(page.getByRole('cell', { name: 'gw-edge-1' }).first()).toBeVisible();
    await expect(page.getByText('running', { exact: true })).toBeVisible();
    await expect(page.getByRole('cell', { name: '12', exact: true })).toBeVisible();
    await expect(page.getByRole('cell', { name: 'posture: disk not encrypted' })).toBeVisible();
    await expect(page.getByText('gw-edge-1 refused tenant-a/rogue-09')).toBeVisible();
    await expect(page.getByText('gw-edge-1 could not load a posture policy')).toBeVisible();
    // The lease the gateway reports shows in the Sessions card.
    await expect(page.getByRole('cell', { name: 'lease-addr-laptop-01' })).toBeVisible();
    expect(callsTo(state, 'GET', '/status').length).toBeGreaterThan(0);
  });
});
