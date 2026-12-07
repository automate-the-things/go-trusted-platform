import type { Request } from '@playwright/test';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * Gateway flow-programming benchmark (#2052, ruling 972).
 *
 * GetPerfFlows installs temporary switch flows, so the gateway page offers it
 * as one admin-only action behind a confirm dialog, gated on the server's
 * capability for POST /api/v1/sdn/gateway/perf/flows. These specs run on the
 * real-server harness against its own platformd (no api-mock), with an admin
 * session the server issues through its WebAuthn flow; without that session
 * they fail, never skip.
 *
 * The perf probes need gatewayd's datapath socket (`gateway_datapath_socket`)
 * or a local OVS with SDN enabled. The real-server platformd
 * (platformd.test.yaml) has neither, so the router lists the route
 * `not-configured: gateway-perf` and answers it 503 (#2703 Codex). The route
 * also admits only a scoped system-tenant admin credential the console's
 * sign-in cannot carry yet (row #1990), so the console holds the run control
 * off with that gap as its title (#2703 review), and nothing is ever sent.
 * docs/ui/coverage-matrix.md marks the operation gated-off for both.
 */

/** The console's reason for holding every gateway control off (web/src/components/features/networking/gateway-console-gate.ts). */
const CONSOLE_GAP =
  "the console's sign-in cannot yet carry the scoped system-tenant credential this gateway route requires (#1990)";

const PERF_FLOWS_PATH = '/api/v1/sdn/gateway/perf/flows';
const FLOWS_OP = `POST ${PERF_FLOWS_PATH}`;
const CAPABILITIES_PATH = '/api/v1/capabilities';

interface Capability {
  op: string;
  enabled: boolean;
  reason?: string;
}

function isPerfFlowsPost(r: Request): boolean {
  return r.url().includes(PERF_FLOWS_PATH) && r.method() === 'POST';
}

test.describe('Gateway flow benchmark', () => {
  test('the run control is disabled not configured and installs nothing', async ({ adminPage }) => {
    const posts: Request[] = [];
    adminPage.on('request', (r) => {
      if (isPerfFlowsPost(r)) posts.push(r);
    });

    const [capsRes] = await Promise.all([
      adminPage.waitForResponse(
        (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === CAPABILITIES_PATH,
      ),
      adminPage.goto('/networking/gateway'),
    ]);
    expect(capsRes.status()).toBe(200);
    const payload = unwrapPayload<{ capabilities?: Capability[] }>(await capsRes.json());
    const cap = (payload.capabilities ?? []).find((c) => c.op === FLOWS_OP);
    expect(cap, `${FLOWS_OP} is in the capabilities`).toBeDefined();
    expect(cap?.enabled, `${FLOWS_OP} is listed disabled`).toBe(false);
    expect(cap?.reason).toBe('not-configured: gateway-perf');

    await expect(adminPage.getByTestId('perf-flows-card')).toBeVisible();
    await expect(adminPage.getByTestId('perf-flows-admin-only')).toHaveCount(0);
    const run = adminPage.getByTestId('perf-flows-run');
    await expect(run).toHaveAttribute('data-capability-op', FLOWS_OP);
    await expect(run).toHaveAttribute('data-capability-enabled', 'false');
    await expect(run).toHaveAttribute('data-integration-gap', 'true');
    await expect(run).toBeDisabled();
    await expect(run).toHaveAttribute('title', CONSOLE_GAP);
    await expect(adminPage.getByTestId('perf-flows-dialog')).toHaveCount(0);
    await expect(adminPage.getByTestId('perf-flows-result')).toHaveCount(0);

    await adminPage.waitForLoadState('networkidle');
    expect(posts).toHaveLength(0);
  });
});
