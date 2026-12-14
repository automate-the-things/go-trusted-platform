import type { Page, Response } from '@playwright/test';
import { expect, requestFetch, test } from './fixtures';
import {
  isServiceNotConfigured,
  type AttestContainerResponse,
  type ContainerMetricsResponse,
  type ExecContainerResponse,
  type GetContainerResponse,
  type PlatformClient,
} from 'trusted-platform-sdk';
import { createWorkload, pushWorkloadImage, removeWorkload, workloadHelper } from './fixtures/compute-workload';
import { unwrapPayload } from './fixtures/wire';

/**
 * The container detail page against the real platformd (#2045, epic #1665).
 *
 * The test daemon (web/e2e/real-server/platformd.test.yaml, compute work_dir
 * in the run directory) runs the local container orchestrator: the server refuses an unknown container id
 * with its not-found reason and the page shows its error state with that
 * reason. A server without compute refuses the load with the structured 503
 * reason SERVICE_NOT_CONFIGURED instead and the page shows "Compute is not
 * available on this node"; the test asserts whichever the server answered.
 * Never an endless spinner. The ops the page's controls gate
 * are checked against GET /api/v1/capabilities.
 *
 * The first describe is read-only: no writes, and no write control is clicked.
 *
 * The live describe runs a container of its own: the e2e-init helper global
 * setup builds (fixtures/e2e-init) is pushed as an image to the daemon's
 * registry, each test creates a container of it through the SDK and removes it
 * in finally, and drives the list link, metrics, exec and attest controls,
 * comparing what the page shows with what the server answered. When the
 * server refuses the create (a runner without a container runtime: "neither
 * docker nor podman found in PATH"), the live tests skip with that reason.
 * No page.route anywhere.
 */

// The SDK retries a 5xx refusal with backoff (1 s, 2 s, 4 s) before the page
// sees it.
const AFTER_RETRIES = { timeout: 20_000 };

/** Waits for the page's own GET of exactly path. */
function apiResponse(page: Page, path: string): Promise<Response> {
  return page.waitForResponse(
    (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === path,
  );
}

const MISSING_CONTAINER = 'e2e-missing-container';

const UNAVAILABLE = 'Compute is not available on this node';

// Every op a control on the container detail page gates.
const DETAIL_OPS = [
  'GET /api/v1/compute/containers/{id}',
  'GET /api/v1/compute/containers/{id}/metrics',
  'POST /api/v1/compute/containers/{id}/exec',
  'POST /api/v1/compute/containers/{id}/attest',
] as const;

test.describe('Container detail page', () => {
  test('a refused container load shows the error state with the server reason', async ({ adminPage, sdk }) => {
    const containerPath = `/api/v1/compute/containers/${MISSING_CONTAINER}`;
    // The page only sends the GET when the server offers the op: read the gate first.
    const caps = await sdk.capabilities.list();
    expect(caps.success, JSON.stringify(caps.error)).toBeTruthy();
    const getCap = (caps.data?.capabilities ?? []).find((c) => c.op === 'GET /api/v1/compute/containers/{id}');
    expect(getCap, 'the capability list carries GET /api/v1/compute/containers/{id}').toBeDefined();

    if (!getCap?.enabled) {
      const containerGets: string[] = [];
      adminPage.on('request', (req) => {
        if (req.method() === 'GET' && new URL(req.url()).pathname === containerPath) {
          containerGets.push(req.url());
        }
      });
      await adminPage.goto(`/compute/containers/${MISSING_CONTAINER}`);
      const reason = getCap?.reason ?? '';
      if (reason.startsWith('not-configured')) {
        // No compute on this node: the page says so and reads nothing.
        await expect(adminPage.getByText(UNAVAILABLE)).toBeVisible(AFTER_RETRIES);
      } else {
        await expect(adminPage.getByTestId('container-info')).toContainText(reason, AFTER_RETRIES);
      }
      expect(containerGets, 'the page sent no container GET while the op is off').toEqual([]);
      return;
    }

    const containerRes = apiResponse(adminPage, `/api/v1/compute/containers/${MISSING_CONTAINER}`);
    await adminPage.goto(`/compute/containers/${MISSING_CONTAINER}`);
    const res = await containerRes;

    expect(res.ok(), `${res.url()} answered ${res.status()} for an unknown container`).toBeFalsy();
    const body: unknown = await res.json();
    // An error envelope carries no payload: unwrapPayload refuses it with the reason.
    expect(() => unwrapPayload(body)).toThrow(/error envelope/);
    const envelope = body as { error?: unknown; reason?: unknown };
    const reason = envelope.error;

    const error = adminPage.getByTestId('container-detail-error');
    if (envelope.reason === 'SERVICE_NOT_CONFIGURED') {
      // No compute on this node: the page says so instead of an error alert.
      await expect(adminPage.getByText(UNAVAILABLE)).toBeVisible(AFTER_RETRIES);
      await expect(error).toHaveCount(0);
      return;
    }
    await expect(error).toBeVisible(AFTER_RETRIES);
    if (typeof reason === 'string' && reason !== '') {
      await expect(error).toContainText(reason);
    }
  });

  test('the server lists every op the container detail page gates', async ({ sdk }) => {
    const res = await sdk.capabilities.list();
    expect(res.success, JSON.stringify(res.error)).toBeTruthy();
    const listed = new Map((res.data?.capabilities ?? []).map((c) => [c.op, c]));

    // Without compute the server still lists each op, disabled with a
    // not-configured reason, so no control reads "not offered".
    const container = await sdk.compute.getContainer(MISSING_CONTAINER);
    const notConfigured = container.success === false && isServiceNotConfigured(container.error);

    for (const op of DETAIL_OPS) {
      const cap = listed.get(op);
      expect(cap, `the capability list carries ${op}`).toBeDefined();
      if (notConfigured) {
        expect(cap?.enabled, `${op} is off without compute`).toBe(false);
        expect(cap?.reason ?? '').toMatch(/^not-configured: /);
      }
    }
  });
});

// The precondition, probed once per file: the first refusal (no helper, or
// the server refusing createContainer) is the reason every later live test
// skips with, without asking again.
let liveRefusal: string | undefined;
let workloadImage: string | undefined;

function skipLive(reason: string): never {
  liveRefusal = reason;
  test.skip(true, reason);
  throw new Error(reason); // test.skip throws first; this narrows the type.
}

/**
 * Runs body on a running container this test created, and removes the
 * container in finally. Skips with the server's reason when it refuses the
 * create.
 */
async function withWorkload(
  adminPage: Page,
  sdk: PlatformClient,
  baseURL: string | undefined,
  body: (id: string) => Promise<void>,
): Promise<void> {
  if (liveRefusal !== undefined) skipLive(liveRefusal);
  const suffix = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  if (workloadImage === undefined) {
    const helper = workloadHelper();
    if ('reason' in helper) skipLive(helper.reason);
    workloadImage = await pushWorkloadImage(
      requestFetch(adminPage.context().request),
      baseURL!,
      `e2e/workload-${suffix}`,
      'v1',
      helper.helper,
    );
  }
  const created = await createWorkload(sdk, workloadImage, `e2e-2045-${suffix}`);
  if ('reason' in created) skipLive(`createContainer refused: ${created.reason}`);
  try {
    await body(created.id);
  } finally {
    await removeWorkload(sdk, created.id);
  }
}

function containerPath(id: string): string {
  return `/api/v1/compute/containers/${encodeURIComponent(id)}`;
}

/** Waits for the page's own POST of exactly path. */
function apiPost(page: Page, path: string): Promise<Response> {
  return page.waitForResponse(
    (r) => r.request().method() === 'POST' && new URL(r.url()).pathname === path,
  );
}

/** Opens the detail page of id and waits until the page has loaded the container. */
async function openDetail(page: Page, id: string): Promise<void> {
  const loaded = apiResponse(page, containerPath(id));
  await page.goto(`/compute/containers/${encodeURIComponent(id)}`);
  const res = await loaded;
  expect(res.ok(), `${res.url()} answered ${res.status()} for a container this test created`).toBe(true);
  await expect(page.getByTestId('container-info')).toContainText('Image', AFTER_RETRIES);
}

test.describe('Container detail page with a live container', () => {
  test('the list links to the detail, which shows what GET answered', async ({ adminPage, sdk, baseURL }) => {
    await withWorkload(adminPage, sdk, baseURL, async (id) => {
      await adminPage.goto('/compute/containers');
      const link = adminPage.locator(`a[href="/compute/containers/${encodeURIComponent(id)}"]`);
      await expect(link).toBeVisible(AFTER_RETRIES);

      const loaded = apiResponse(adminPage, containerPath(id));
      await link.click();
      const res = await loaded;
      expect(res.ok(), `${res.url()} answered ${res.status()}`).toBe(true);
      const shown = unwrapPayload<GetContainerResponse>(await res.json()).container;
      await expect(adminPage).toHaveURL(new RegExp(`/compute/containers/${encodeURIComponent(id)}$`));

      const got = await sdk.compute.getContainer(id);
      expect(got.success, JSON.stringify(got.error)).toBe(true);
      const container = got.data!.container;
      expect(container.id).toBe(id);
      const info = adminPage.getByTestId('container-info');
      await expect(info).toContainText(container.config?.image || '-', AFTER_RETRIES);
      await expect(info).toContainText(container.hostId || '-');
      await expect(info).toContainText(container.createdAt || '-');
      // The state is the page's own read: the SDK read may come later.
      await expect(info).toContainText(shown.state || '-');
    });
  });

  test('the metrics card shows what the server answered', async ({ adminPage, sdk, baseURL }) => {
    await withWorkload(adminPage, sdk, baseURL, async (id) => {
      const metricsRes = apiResponse(adminPage, `${containerPath(id)}/metrics`);
      await openDetail(adminPage, id);
      const res = await metricsRes;
      const body: unknown = await res.json();
      const card = adminPage.getByTestId('container-metrics');
      if (!res.ok()) {
        const reason = (body as { error?: unknown }).error;
        await expect(adminPage.getByTestId('container-metrics-error')).toBeVisible(AFTER_RETRIES);
        if (typeof reason === 'string' && reason !== '') {
          await expect(adminPage.getByTestId('container-metrics-error')).toContainText(reason);
        }
        return;
      }
      const m = unwrapPayload<ContainerMetricsResponse>(body).metrics;
      await expect(card).toContainText(`${m.cpuUsagePercent}%`, AFTER_RETRIES);
      await expect(card).toContainText(`${m.memoryUsedMb} / ${m.memoryLimitMb} MB`);
      await expect(card).toContainText(`${m.networkRxBytes} / ${m.networkTxBytes} B`);
      await expect(card).toContainText(`${m.uptimeSeconds} s`);
    });
  });

  test('a command runs in the container and its output is shown', async ({ adminPage, sdk, baseURL }) => {
    await withWorkload(adminPage, sdk, baseURL, async (id) => {
      await openDetail(adminPage, id);
      await adminPage.locator('#container-exec-command').fill('echo e2e-2045');
      const execRes = apiPost(adminPage, `${containerPath(id)}/exec`);
      await adminPage.getByRole('button', { name: 'Run' }).click();
      const res = await execRes;
      const body: unknown = await res.json();
      expect(res.ok(), `${res.url()} answered ${res.status()}: ${JSON.stringify(body)}`).toBe(true);
      const result = unwrapPayload<ExecContainerResponse>(body);

      const output = adminPage.getByTestId('container-exec-output');
      await expect(output).toContainText(`Exit code ${result.exitCode ?? 0}`, AFTER_RETRIES);
      await expect(output).toContainText('e2e-2045');
      expect(result.exitCode ?? 0).toBe(0);
    });
  });

  test('the container is attested and the verdict is shown', async ({ adminPage, sdk, baseURL }) => {
    await withWorkload(adminPage, sdk, baseURL, async (id) => {
      await openDetail(adminPage, id);
      const attestRes = apiPost(adminPage, `${containerPath(id)}/attest`);
      await adminPage.getByRole('button', { name: 'Attest' }).click();
      const res = await attestRes;
      const body: unknown = await res.json();
      if (!res.ok()) {
        // A refused attestation shows the server's reason, never a verdict.
        const reason = (body as { error?: unknown }).error;
        await expect(adminPage.getByText('Attestation failed').first()).toBeVisible(AFTER_RETRIES);
        if (typeof reason === 'string' && reason !== '') {
          await expect(adminPage.getByText(reason).first()).toBeVisible();
        }
        await expect(adminPage.getByTestId('container-attest-result')).toHaveCount(0);
        return;
      }
      const verdict = unwrapPayload<AttestContainerResponse>(body);
      const result = adminPage.getByTestId('container-attest-result');
      await expect(result).toContainText(new RegExp(`Verified\\s*${verdict.verified ? 'yes' : 'no'}`), AFTER_RETRIES);
      const status = verdict.status;
      if (status) {
        await expect(result).toContainText(status.message || (status.success ? 'success' : 'failed'));
      }
      for (const pcr of verdict.pcrValues ?? []) {
        await expect(result).toContainText(`PCR ${pcr.index} (${pcr.bank})`);
        await expect(result).toContainText(pcr.value);
      }
    });
  });
});
