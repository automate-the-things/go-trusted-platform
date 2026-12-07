import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, type Answer } from '@/test/control-plane-fetch';
import { PlatformClient, PlatformProvider } from 'trusted-platform-sdk';
import APIGatewayPage from './page';

// Slice 7 of docs/plans/2051.md: the Reported Gateways table reads
// ListGatewaySnapshots, the selected gateway's detail reads
// GetGatewaySnapshot, and the Admitted VTEPs card reads
// ListGatewayAdmittedVTEPs and GetGatewayAdmittedVTEP, all through the SDK
// against the stubbed web service routes, each behind its capability.

vi.mock('@/components/features/networking/gateway-snapshot-detail', () => ({
  GatewaySnapshotDetail: ({ snapshot }: { snapshot: { gateway_id: string; hostname?: string } }) => (
    <div data-testid="snapshot-detail">
      {snapshot.gateway_id} {snapshot.hostname}
    </div>
  ),
}));

const CAPS = 'GET /api/v1/capabilities';
const LIST_SNAPSHOTS = 'GET /api/v1/gateway/snapshots';
const GET_SNAPSHOT = 'GET /api/v1/gateway/snapshots/{gateway_id}';
const LIST_VTEPS = 'GET /api/v1/sdn/gateway/overlay/vteps';
const GET_VTEP = 'GET /api/v1/sdn/gateway/overlay/vteps/{vtep}';
const OPS = [LIST_SNAPSHOTS, GET_SNAPSHOT, LIST_VTEPS, GET_VTEP];
const REASON = 'not-configured: gateway';

function caps(off: string[] = []): Answer {
  const capabilities = OPS.map((op) =>
    off.includes(op) ? { op, kind: 'route', enabled: false, reason: REASON } : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const notConfigured: Answer = {
  status: 503,
  body: { code: 503, success: false, error: 'gateway not configured', reason: 'SERVICE_NOT_CONFIGURED', service: 'gateway' },
};

function routes(off: string[] = []): Record<string, Answer> {
  return {
    [CAPS]: caps(off),
    'GET /api/v1/gateway/status': notConfigured,
    'GET /api/v1/gateway/bgp/status': notConfigured,
    'GET /api/v1/gateway/bgp/prefixes': notConfigured,
    'GET /api/v1/gateway/ipam/pools': notConfigured,
    // protojson, as the web service answers the RPCs.
    'GET /api/v1/gateway/snapshots': ok({
      snapshots: [
        { gatewayId: 'gw-1', hostname: 'edge-a', mode: 'router', reportedAt: '2026-12-01T00:00:00Z', health: { status: 'healthy' } },
        { gatewayId: 'gw-2', hostname: 'edge-b', mode: 'router', reportedAt: '2026-12-01T00:00:00Z' },
      ],
    }),
    'GET /api/v1/gateway/snapshots/gw-1': ok({
      snapshot: { gatewayId: 'gw-1', hostname: 'edge-a-live', reportedAt: '2026-12-01T00:01:00Z' },
    }),
    'GET /api/v1/gateway/snapshots/gw-2': ok({
      snapshot: { gatewayId: 'gw-2', hostname: 'edge-b-live', reportedAt: '2026-12-01T00:01:00Z' },
    }),
    'GET /api/v1/sdn/gateway/overlay/vteps': ok({
      vteps: [{ vtep: '10.0.0.1', hostname: 'node-1', deviceId: '7', serial: 'SN-1', verdictAt: '2026-12-01T00:00:00Z' }],
    }),
    'GET /api/v1/sdn/gateway/overlay/vteps/10.0.0.1': ok({
      vtep: {
        vtep: '10.0.0.1',
        hostname: 'node-1',
        deviceId: '7',
        serial: 'SN-1',
        allocationId: 'alloc-9',
        baselineSource: 'manifest',
        profileId: '3',
      },
    }),
  };
}

// urls lists "METHOD path?query" for every request the SDK sent.
function urls(): string[] {
  const calls = (fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit | undefined][] } }).mock.calls;
  return calls.map(([input, init]) => {
    const url = new URL(input instanceof Request ? input.url : String(input), 'https://control-plane.test');
    return `${(init?.method ?? 'GET').toUpperCase()} ${url.pathname}${url.search}`;
  });
}

// The SDK retries a GET 503 with backoff; the typed not-configured answers
// the local gateway reads get here are final, so this client does not retry.
function renderPage() {
  const client = new PlatformClient({ baseUrl: 'https://control-plane.test/api', retry: { maxRetries: 0 } });
  render(
    <PlatformProvider client={client}>
      <APIGatewayPage />
    </PlatformProvider>,
  );
}

describe('APIGatewayPage gateway snapshots and admitted VTEPs', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('lists the reported gateways from GET /gateway/snapshots and details the selected one from GET /gateway/snapshots/{id}', async () => {
    stubControlPlane(routes());
    renderPage();

    const table = await screen.findByTestId('reported-gateways-table');
    await waitFor(() => expect(table.textContent).toContain('gw-2'));
    expect(table.textContent).toContain('edge-a');
    await waitFor(() => expect(screen.getByTestId('snapshot-detail').textContent).toContain('edge-a-live'));
    expect(urls()).toContain('GET /api/v1/gateway/snapshots/gw-1');
    expect(urls()).not.toContain('GET /api/v1/gateway/state');

    await act(async () => {
      fireEvent.click(within(table).getByText('gw-2'));
    });
    await waitFor(() => expect(screen.getByTestId('snapshot-detail').textContent).toContain('edge-b-live'));
  });

  it("lists the selected gateway's admitted VTEPs and shows one VTEP's detail from its own read", async () => {
    stubControlPlane(routes());
    renderPage();

    const table = await screen.findByTestId('admitted-vteps-table');
    await waitFor(() => expect(table.textContent).toContain('10.0.0.1'));
    expect(table.textContent).toContain('node-1');
    expect(urls()).toContain('GET /api/v1/sdn/gateway/overlay/vteps?gateway_id=gw-1');

    const name = 'Details 10.0.0.1';
    await waitFor(() =>
      expect(screen.getByRole('button', { name }).getAttribute('data-capability-enabled')).toBe('true'),
    );
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name }));
    });
    const detail = await screen.findByTestId('admitted-vtep-detail');
    await waitFor(() => expect(detail.textContent).toContain('alloc-9'));
    expect(detail.textContent).toContain('manifest');
    expect(urls()).toContain('GET /api/v1/sdn/gateway/overlay/vteps/10.0.0.1?gateway_id=gw-1');
  });

  it('says the overlay is not configured when the VTEP read answers the typed 503', async () => {
    stubControlPlane({ ...routes(), 'GET /api/v1/sdn/gateway/overlay/vteps': notConfigured });
    renderPage();

    expect((await screen.findByTestId('admitted-vteps-not-configured')).textContent).toContain(
      'gateway not configured',
    );
    expect(screen.queryByTestId('admitted-vteps-error')).toBeNull();
  });

  it('says the gateway service is not configured when the snapshot list answers the typed 503', async () => {
    stubControlPlane({ ...routes(), 'GET /api/v1/gateway/snapshots': notConfigured });
    renderPage();

    expect((await screen.findByTestId('reported-gateways-not-configured')).textContent).toContain(
      'gateway not configured',
    );
    expect(screen.queryByTestId('reported-gateways-error')).toBeNull();
    expect(screen.queryByTestId('reported-gateways-table')).toBeNull();
  });

  it('marks the empty and failed snapshot reads for the real-server spec', async () => {
    stubControlPlane({ ...routes(), 'GET /api/v1/gateway/snapshots': ok({ snapshots: [] }) });
    renderPage();
    expect(await screen.findByTestId('reported-gateways-empty')).toBeTruthy();
    cleanup();

    stubControlPlane({
      ...routes(),
      'GET /api/v1/gateway/snapshots': { status: 500, body: { code: 500, success: false, error: 'store down' } },
    });
    renderPage();
    expect((await screen.findByTestId('reported-gateways-error')).textContent).toContain('store down');
  });

  it('withholds every read the server does not offer and sends none of them', async () => {
    stubControlPlane(routes(OPS));
    renderPage();

    expect((await screen.findByTestId('reported-gateways-withheld')).textContent).toContain(REASON);
    expect((await screen.findByTestId('admitted-vteps-withheld')).textContent).toContain(REASON);
    expect(screen.queryByTestId('snapshot-detail')).toBeNull();
    expect(urls().filter((u) => u.includes('/gateway/snapshots') || u.includes('/overlay/vteps'))).toEqual([]);
  });
});
