import type { Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { test, expect } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * Networking pages (SDN bridges, VLANs, ports, flows, gateway, DNS,
 * overlays, PXE) against the real-server harness (#2035, port of the mocked
 * networking.spec.ts).
 *
 * Each case reads the answer the page itself got and asserts the page shows
 * that answer: the rows, the empty list, the not-configured state or the
 * server's refusal. Bridges, VLANs, ports and DNS zones are seeded through
 * the SDK when the server's capability list offers their create op. The held
 * spinners, the injected 500s and 503 prose, the reporting gateway and the
 * PXE-booted devices stay in the mocked networking.spec.ts: no real server
 * answers them on demand.
 */

const BRIDGES = '/api/v1/sdn/bridges';
const CREATE_BRIDGE = 'POST /api/v1/sdn/bridges';
const CREATE_VLAN = 'POST /api/v1/sdn/bridges/{bridge_id}/vlans';
const ZONES = '/api/v1/dns/zones';
const LIST_ZONES = 'GET /api/v1/dns/zones';
const CREATE_ZONE = 'POST /api/v1/dns/zones';
const REGISTER = 'POST /api/v1/dns/register';
const DELETE_ZONE = 'DELETE /api/v1/dns/zones/{zone}';
const VNIS = '/api/v1/overlay/vnis';
const CREATE_VNI = 'POST /api/v1/overlay/vnis';
const GATEWAY_STATUS = '/api/v1/gateway/status';
const GATEWAY_BGP_STATUS = '/api/v1/gateway/bgp/status';
const GATEWAY_PREFIXES = '/api/v1/gateway/bgp/prefixes';
const IPAM_POOLS = '/api/v1/gateway/ipam/pools';
const PXE_STATUS = '/api/v1/pxe/status';
const PXE_DEVICES = '/api/v1/pxe/devices';

/** The SDK retries a 5xx read three times with backoff before the page shows it. */
const SETTLED = { timeout: 20_000 };

interface Answer {
  status: number;
  body: Record<string, unknown>;
}

interface BridgeRow {
  id: string;
  status?: string;
  config?: { name?: string };
}

const bridgeName = (b: BridgeRow): string => b.config?.name || b.id;

/** The badge the SDN page shows for a bridge status (web/src/lib/sdn-wire.ts). */
const bridgeBadge = (b: BridgeRow): string =>
  b.status === 'BRIDGE_STATUS_UP' ? 'active' : b.status === 'BRIDGE_STATUS_ERROR' ? 'error' : 'pending';

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const unique = (prefix: string) => `${prefix}-${Date.now().toString(36)}`;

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

const list = <T>(a: Answer, key: string): T[] => (Array.isArray(a.body[key]) ? (a.body[key] as T[]) : []);

/** The structured 503 a node answers for a service it does not run. */
const notConfigured = (a: Answer | null): boolean =>
  !!a && a.status === 503 && JSON.stringify(a.body).includes('SERVICE_NOT_CONFIGURED');

/**
 * The page's own GET of a path (exact string, or a pattern), or null when
 * the page sends none in time (a read its capability gate withholds).
 */
function ownGet(page: Page, path: string | RegExp, timeout = 30_000): Promise<Answer | null> {
  return page
    .waitForResponse(
      (r) => {
        if (r.request().method() !== 'GET') return false;
        const p = new URL(r.url()).pathname;
        return typeof path === 'string' ? p === path : path.test(p);
      },
      { timeout },
    )
    .then(answerOf)
    .catch(() => null);
}

/** The server's capability answers, by op. */
async function capabilities(sdk: PlatformClient): Promise<Map<string, boolean>> {
  const res = await sdk.capabilities.list();
  expect(res.success, JSON.stringify(res.error)).toBeTruthy();
  return new Map((res.data?.capabilities ?? []).map((c) => [c.op, c.enabled === true]));
}

/** A seeded bridge, or null when the server offers no bridge create. */
async function seedBridge(sdk: PlatformClient, caps: Map<string, boolean>): Promise<{ id: string; name: string } | null> {
  if (!caps.get(CREATE_BRIDGE)) return null;
  const probe = await sdk.sdn.listBridges();
  if (!probe.success) return null;
  const name = unique('e2e-br');
  const created = await sdk.sdn.createBridge({ config: { name } });
  expect(created.success, JSON.stringify(created.error)).toBeTruthy();
  return { id: created.data?.bridge?.id ?? name, name };
}

async function dropBridge(sdk: PlatformClient, b: { id: string } | null) {
  if (b) await sdk.sdn.deleteBridge(b.id, true).catch(() => null);
}

/**
 * Asserts a Gated control is shown for its op, and withheld (disabled, with
 * a reason) when the server lists the op off. An op the server lists on can
 * still be withheld for a backend the page knows is down (gated.tsx).
 */
async function expectGate(page: Page, name: RegExp, op: string, caps: Map<string, boolean>) {
  const control = page.getByRole('button', { name }).first();
  await expect(control).toBeVisible(SETTLED);
  await expect(control).toHaveAttribute('data-capability-op', op);
  if (!caps.get(op)) {
    await expect(control).toHaveAttribute('data-capability-enabled', 'false');
    await expect(control).toBeDisabled();
    await expect(control).toHaveAttribute('title', /.+/);
  }
}

test.describe('Networking, real server', () => {
  test.describe('SDN bridges', () => {
    test('lists the bridges the server answers, a seeded one included, each with its status badge', async ({
      adminPage,
      sdk,
    }) => {
      const seed = await seedBridge(sdk, await capabilities(sdk));
      try {
        const res = ownGet(adminPage, BRIDGES);
        await adminPage.goto('/networking/sdn');
        const a = await res;
        await expect(adminPage.getByRole('heading', { name: /software-defined networking/i })).toBeVisible(SETTLED);
        await expect(adminPage.getByText('Virtual Networks')).toBeVisible(SETTLED);
        if (!a || a.status >= 400) return;
        const bridges = list<BridgeRow>(a, 'bridges');
        if (seed) expect(bridges.some((b) => b.id === seed.id || bridgeName(b) === seed.name)).toBe(true);
        for (const b of bridges.slice(0, 5)) {
          const row = adminPage.getByRole('row', { name: new RegExp(escape(bridgeName(b))) }).first();
          await expect(row).toBeVisible();
          await expect(row).toContainText(bridgeBadge(b));
        }
      } finally {
        await dropBridge(sdk, seed);
      }
    });
  });

  test.describe('SDN VLANs', () => {
    test("shows the VLANs the server answers for the page's bridge, a seeded one included", async ({
      adminPage,
      sdk,
    }) => {
      const caps = await capabilities(sdk);
      const seed = await seedBridge(sdk, caps);
      const vlanName = unique('e2e-vlan');
      try {
        if (seed && caps.get(CREATE_VLAN)) {
          const v = await sdk.sdn.createVLAN({ config: { vlanId: 3001, name: vlanName, bridgeId: seed.id } });
          expect(v.success, JSON.stringify(v.error)).toBeTruthy();
        }
        const bridgesRes = ownGet(adminPage, BRIDGES);
        const vlansRes = ownGet(adminPage, /^\/api\/v1\/sdn\/bridges\/[^/]+\/vlans$/);
        await adminPage.goto('/networking/vlans');
        const bridges = await bridgesRes;
        if (!bridges || bridges.status >= 400) {
          await expect(adminPage.getByText('Error Loading VLANs')).toBeVisible(SETTLED);
          return;
        }
        const first = list<BridgeRow>(bridges, 'bridges')[0];
        const vlans = first ? await vlansRes : null;
        if (vlans && vlans.status >= 400) {
          await expect(adminPage.getByText('Error Loading VLANs')).toBeVisible(SETTLED);
          return;
        }
        await expect(adminPage.getByRole('heading', { name: 'VLAN Management' })).toBeVisible(SETTLED);
        await expect(adminPage.getByText(/vlan id/i).first()).toBeVisible();
        const rows = vlans ? list<{ id?: string; config?: { vlanId?: number; name?: string } }>(vlans, 'vlans') : [];
        for (const v of rows.slice(0, 5)) {
          const shown = v.config?.name || `VLAN ${v.config?.vlanId ?? v.id}`;
          await expect(adminPage.getByText(shown, { exact: true }).first()).toBeVisible();
        }
        if (seed && caps.get(CREATE_VLAN) && first?.id === seed.id) {
          await expect(adminPage.getByText(vlanName, { exact: true }).first()).toBeVisible();
        }
      } finally {
        await dropBridge(sdk, seed);
      }
    });

    test('offers Create VLAN, gated on the server capability', async ({ adminPage, sdk }) => {
      const caps = await capabilities(sdk);
      const bridgesRes = ownGet(adminPage, BRIDGES);
      await adminPage.goto('/networking/vlans');
      const bridges = await bridgesRes;
      test.skip(!bridges || bridges.status >= 400, 'the server refuses the bridge list: the page shows its error');
      await expect(adminPage.getByRole('heading', { name: 'VLAN Management' })).toBeVisible(SETTLED);
      await expectGate(adminPage, /create vlan/i, CREATE_VLAN, caps);
    });
  });

  test.describe('SDN ports', () => {
    test("shows the ports the server answers for the page's bridge, with their state and traffic", async ({
      adminPage,
      sdk,
    }) => {
      const seed = await seedBridge(sdk, await capabilities(sdk));
      try {
        if (seed) {
          const added = await sdk.sdn.addPort({ bridgeId: seed.id, config: { name: 'e2e-p1' } });
          expect(added.success, JSON.stringify(added.error)).toBeTruthy();
        }
        const bridgesRes = ownGet(adminPage, BRIDGES);
        const portsRes = ownGet(adminPage, /^\/api\/v1\/sdn\/bridges\/[^/]+\/ports$/);
        await adminPage.goto('/networking/ports');
        const bridges = await bridgesRes;
        if (bridges?.status === 503) {
          await expect(adminPage.getByTestId('sdn-not-configured')).toBeVisible(SETTLED);
          return;
        }
        if (!bridges || bridges.status >= 400) {
          await expect(adminPage.getByText('Error Loading Ports')).toBeVisible(SETTLED);
          return;
        }
        const first = list<BridgeRow>(bridges, 'bridges')[0];
        const ports = first ? await portsRes : null;
        if (ports && ports.status >= 400) {
          await expect(adminPage.getByText('Error Loading Ports')).toBeVisible(SETTLED);
          return;
        }
        await expect(adminPage.getByRole('heading', { name: 'SDN Ports' })).toBeVisible(SETTLED);
        await expect(adminPage.getByText('Total Ports')).toBeVisible();
        const rows = ports ? list<{ config?: { name?: string } }>(ports, 'ports') : [];
        if (rows.length > 0) await expect(adminPage.getByText(/rx traffic|tx traffic/i).first()).toBeVisible();
        for (const [i, p] of rows.slice(0, 5).entries()) {
          await expect(adminPage.getByText(p.config?.name || `port-${i}`, { exact: true }).first()).toBeVisible();
        }
        if (seed && first?.id === seed.id) {
          await expect(adminPage.getByText('e2e-p1', { exact: true }).first()).toBeVisible();
        }
      } finally {
        await dropBridge(sdk, seed);
      }
    });
  });

  test.describe('SDN flows', () => {
    test("shows the flow rules the server answers for the page's bridge, with their statistics", async ({
      adminPage,
    }) => {
      const bridgesRes = ownGet(adminPage, BRIDGES);
      const flowsRes = ownGet(adminPage, /^\/api\/v1\/sdn\/bridges\/[^/]+\/flows$/);
      await adminPage.goto('/networking/flows');
      const bridges = await bridgesRes;
      if (!bridges || bridges.status >= 400) {
        await expect(adminPage.getByText('Error Loading Flows')).toBeVisible(SETTLED);
        return;
      }
      const first = list<BridgeRow>(bridges, 'bridges')[0];
      const flows = first ? await flowsRes : null;
      if (flows && flows.status >= 400) {
        await expect(adminPage.getByText('Error Loading Flows')).toBeVisible(SETTLED);
        return;
      }
      await expect(adminPage.getByRole('heading', { name: 'OpenFlow Rules' })).toBeVisible(SETTLED);
      await expect(adminPage.getByText('Total Rules')).toBeVisible();
      await expect(adminPage.getByText('Total Packets')).toBeVisible();
      const rows = flows ? list<{ id: string; config?: { metadata?: Record<string, string> } }>(flows, 'flows') : [];
      for (const f of rows.slice(0, 5)) {
        await expect(adminPage.getByText(f.config?.metadata?.['name'] || f.id, { exact: true }).first()).toBeVisible();
      }
    });
  });

  test.describe('Gateway', () => {
    test('shows the local gateway status the server answers, or that this node runs no gatewayd', async ({
      adminPage,
    }) => {
      // The page shows the gatewayd note only when all four local reads answer SERVICE_NOT_CONFIGURED.
      const reads = [GATEWAY_STATUS, GATEWAY_BGP_STATUS, GATEWAY_PREFIXES, IPAM_POOLS].map((p) =>
        ownGet(adminPage, p),
      );
      await adminPage.goto('/networking/gateway');
      const answers = await Promise.all(reads);
      const a = answers[0];
      await expect(adminPage.getByRole('heading', { name: 'Gateway', exact: true })).toBeVisible(SETTLED);
      if (answers.every(notConfigured)) {
        await expect(adminPage.getByText(/this node does not run gatewayd/i)).toBeVisible(SETTLED);
        await expect(adminPage.getByText('Unhealthy')).toHaveCount(0);
        await expect(adminPage.getByText(/error loading local gateway service/i)).toHaveCount(0);
      } else if (!a || notConfigured(a) || a.status >= 400) {
        await expect(adminPage.getByText(/error loading local gateway service/i)).toBeVisible(SETTLED);
      } else {
        await expect(adminPage.getByText(/healthy|active/i).first()).toBeVisible(SETTLED);
        await expect(adminPage.getByText(/this node does not run gatewayd/i)).toHaveCount(0);
      }
    });

    test('shows the BGP card with what the server answers', async ({ adminPage }) => {
      await adminPage.goto('/networking/gateway');
      const card = adminPage.getByTestId('bgp-peers-card');
      await expect(card).toBeVisible(SETTLED);
      await expect(card.getByText(/bgp|peer/i).first()).toBeVisible();
    });

    test('shows the IPAM pools the server answers', async ({ adminPage }) => {
      const res = ownGet(adminPage, IPAM_POOLS, 15_000);
      await adminPage.goto('/networking/gateway');
      const a = await res;
      await expect(adminPage.getByRole('heading', { name: 'Gateway', exact: true })).toBeVisible(SETTLED);
      if (!a || a.status >= 400) return;
      for (const p of list<{ cidr?: string }>(a, 'pools').slice(0, 5)) {
        if (p.cidr) await expect(adminPage.getByText(p.cidr).first()).toBeVisible(SETTLED);
      }
    });
  });

  test.describe('DNS', () => {
    test('lists the zones the server answers, a registered one included, with Add Zone and the total', async ({
      adminPage,
      sdk,
    }) => {
      const caps = await capabilities(sdk);
      const zone = `e2e-net-${Date.now()}.test.`;
      const bare = zone.replace(/\.$/, '');
      let seeded = false;
      try {
        if (caps.get(REGISTER) && caps.get(DELETE_ZONE)) {
          const reg = await sdk.dns.register({ fqdn: `host.${bare}`, ip: '192.0.2.252' });
          expect(reg.success, `register host.${bare} failed: ${JSON.stringify(reg.error)}`).toBeTruthy();
          seeded = true;
        }
        const res = ownGet(adminPage, ZONES, 15_000);
        await adminPage.goto('/networking/dns');
        await expect(adminPage.getByRole('heading', { name: 'DNS Zones' })).toBeVisible(SETTLED);
        if (!caps.get(LIST_ZONES)) {
          await expect(adminPage.getByTestId('dns-not-enabled')).toBeVisible(SETTLED);
          return;
        }
        const a = await res;
        await expect(adminPage.getByRole('button', { name: /add zone/i }).first()).toBeVisible();
        await expectGate(adminPage, /add zone/i, CREATE_ZONE, caps);
        if (!a || a.status >= 400) return;
        await expect(adminPage.getByText('Total Zones')).toBeVisible();
        const zones = list<{ name?: string; zone?: string }>(a, 'zones');
        for (const z of zones.slice(0, 5)) {
          const name = (z.name ?? z.zone ?? '').replace(/\.$/, '');
          if (name) await expect(adminPage.getByText(new RegExp(`^${escape(name)}\\.?$`)).first()).toBeVisible();
        }
        if (seeded) {
          expect(zones.some((z) => (z.name ?? z.zone ?? '').replace(/\.$/, '') === bare)).toBe(true);
        }
      } finally {
        if (seeded) await sdk.dns.deleteZone(zone).catch(() => null);
      }
    });
  });

  test.describe('Overlay networks', () => {
    test('lists the VNIs the server answers, with the overlay statistics, or its refusal', async ({ adminPage }) => {
      const res = ownGet(adminPage, VNIS, 15_000);
      await adminPage.goto('/networking/overlays');
      const a = await res;
      await expect(adminPage.getByRole('heading', { name: 'Network Overlays' })).toBeVisible(SETTLED);
      if (!a) return;
      if (a.status >= 400) {
        await expect(adminPage.getByTestId('overlays-list-error')).toBeVisible(SETTLED);
        return;
      }
      await expect(adminPage.getByText('Total Overlays')).toBeVisible();
      const vnis = list<{ config: { vni?: number; name?: string } }>(a, 'vnis');
      if (vnis.length === 0) {
        await expect(adminPage.getByText('No network overlays found')).toBeVisible();
        return;
      }
      const table = adminPage.getByTestId('overlays-table');
      await expect(table).toBeVisible();
      for (const v of vnis.slice(0, 5)) {
        const label = v.config.name || `VNI-${v.config.vni}`;
        await expect(table.getByText(label, { exact: true }).first()).toBeVisible();
      }
    });

    test('offers Create Overlay, gated on the server capability', async ({ adminPage, sdk }) => {
      const caps = await capabilities(sdk);
      await adminPage.goto('/networking/overlays');
      await expect(adminPage.getByRole('heading', { name: 'Network Overlays' })).toBeVisible(SETTLED);
      await expectGate(adminPage, /create overlay/i, CREATE_VNI, caps);
    });
  });

  test.describe('PXE', () => {
    test('shows the PXE service status and devices the server answers, or that PXE is not on this node', async ({
      adminPage,
    }) => {
      const statusRes = ownGet(adminPage, PXE_STATUS);
      const devicesRes = ownGet(adminPage, PXE_DEVICES);
      await adminPage.goto('/networking/pxe');
      const [status, devices] = await Promise.all([statusRes, devicesRes]);
      if (notConfigured(status) || notConfigured(devices)) {
        await expect(adminPage.getByRole('heading', { name: 'PXE Boot' })).toBeVisible(SETTLED);
        await expect(adminPage.getByText(/pxe is not available on this node/i)).toBeVisible(SETTLED);
        await expect(adminPage.getByRole('heading', { name: /error loading pxe boot/i })).toHaveCount(0);
        return;
      }
      if (!status || !devices || status.status >= 400 || devices.status >= 400) {
        await expect(adminPage.getByRole('heading', { name: /error loading pxe boot/i })).toBeVisible(SETTLED);
        return;
      }
      await expect(adminPage.getByRole('heading', { name: 'PXE Boot' })).toBeVisible(SETTLED);
      const svc = (status.body.status ?? {}) as { running?: boolean };
      await expect(adminPage.getByText(svc.running ? 'Running' : 'Stopped', { exact: true }).first()).toBeVisible();
      const rows = list<{ macAddress?: string }>(devices, 'devices');
      if (rows.length === 0) {
        await expect(adminPage.getByText(/no devices found/i).first()).toBeVisible();
      }
      for (const d of rows.slice(0, 5)) {
        if (d.macAddress) await expect(adminPage.getByText(d.macAddress).first()).toBeVisible();
      }
    });
  });

  test.describe('Access control', () => {
    // A tenant member (memberPage: invited, registered through the link, not
    // owner) stays on the page and sees what the server answers its session.
    test('lets a tenant member view the VLAN page the server answers', async ({ memberPage }) => {
      const res = ownGet(memberPage, BRIDGES);
      await memberPage.goto('/networking/vlans');
      const a = await res;
      await expect(memberPage).not.toHaveURL(/\/auth\/webauthn/);
      if (!a || a.status >= 400) {
        await expect(memberPage.getByText('Error Loading VLANs')).toBeVisible(SETTLED);
      } else {
        await expect(
          memberPage.getByRole('heading', { name: 'VLAN Management' }).or(memberPage.getByText('Error Loading VLANs')),
        ).toBeVisible(SETTLED);
      }
    });

    test('redirects a signed-out visitor to login', async ({ page }) => {
      await page.goto('/networking/vlans');
      await expect(page).toHaveURL(/\/auth\/webauthn/);
    });
  });

  test.describe('Navigation', () => {
    test('opens each networking page directly', async ({ adminPage }) => {
      for (const path of ['/networking/vlans', '/networking/dns', '/networking/pxe']) {
        await adminPage.goto(path);
        await expect(adminPage).toHaveURL(new RegExp(`${escape(path)}/?$`));
        await expect(adminPage.getByRole('heading').first()).toBeVisible(SETTLED);
      }
    });
  });
});
