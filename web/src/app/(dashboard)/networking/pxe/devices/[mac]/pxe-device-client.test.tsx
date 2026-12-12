import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import PXEDeviceClient from './pxe-device-client';

// #2062: the PXE device page reads one device by MAC with its events, sets
// its state, marks it enrolled and starts or stops the PXE service, all
// through usePXEDeviceDetail on the real SDK client.

vi.mock('next/navigation', () => ({
  useParams: () => ({ mac: '02:00:00:00:00:01' }),
  usePathname: () => '/networking/pxe/devices/02:00:00:00:00:01',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn() }),
}));

const MAC_PATH = 'GET /api/v1/pxe/devices/mac/02%3A00%3A00%3A00%3A00%3A01';
const EVENTS_PATH = 'GET /api/v1/pxe/devices/dev-1/events';
const STATE_PATH = 'PUT /api/v1/pxe/devices/dev-1/state';
const ENROLLED_PATH = 'POST /api/v1/pxe/devices/dev-1/enrolled';

const DEVICE = ok({
  device: {
    id: 'dev-1',
    macAddress: '02:00:00:00:00:01',
    state: 'PROVISIONING_STATE_INSTALLING',
    stateReason: 'image fetched',
    currentVlan: 20,
    targetVlan: 30,
    retryCount: 1,
    createdAt: '2026-11-01T00:00:00Z',
    updatedAt: '2026-11-01T00:05:00Z',
  },
});

const EVENTS = ok({
  events: [
    {
      id: 'e1',
      deviceId: 'dev-1',
      timestamp: '2026-11-01T00:01:00Z',
      eventType: 'PXE_BOOT_STARTED',
      fromState: 'DISCOVERED',
      toState: 'BOOTING',
    },
    {
      id: 'e2',
      deviceId: 'dev-1',
      timestamp: '2026-11-01T00:04:00Z',
      eventType: 'INSTALL_STARTED',
      fromState: 'BOOTING',
      toState: 'INSTALLING',
      error: 'mirror slow',
    },
  ],
});

const PXE_OPS = [
  'GET /api/v1/pxe/devices/{id}',
  'GET /api/v1/pxe/devices/mac/{mac}',
  'GET /api/v1/pxe/devices/{id}/events',
  'PUT /api/v1/pxe/devices/{id}/state',
  'POST /api/v1/pxe/devices/{id}/enrolled',
  'POST /api/v1/pxe/start',
  'POST /api/v1/pxe/stop',
] as const;

// The capabilities listing as the server answers it: every PXE op enabled
// but those in `off`, which carry the server's reason.
function caps(off: string[] = []): Answer {
  const capabilities = PXE_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: pxe' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function stub(extra: Record<string, Answer> = {}) {
  return stubControlPlane({
    'GET /api/v1/capabilities': caps(),
    [MAC_PATH]: DEVICE,
    [EVENTS_PATH]: EVENTS,
    ...extra,
  });
}

async function renderPage() {
  render(withControlPlane(<PXEDeviceClient />));
  await screen.findByText('dev-1');
}

function count(sent: { method: string; path: string }[], key: string) {
  return sent.filter((r) => `${r.method} ${r.path}` === key).length;
}

// hold keeps the stubbed control plane's answer to one "METHOD /path"
// request until release() is called, so a test sees the page while that
// request is in flight. The key matches the decoded path.
function hold(key: string): () => void {
  let release!: () => void;
  const held = new Promise<void>((r) => {
    release = r;
  });
  const answer = globalThis.fetch;
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (`${(init?.method ?? 'GET').toUpperCase()} ${url.pathname}` === key) {
        await held;
      }
      return answer(input, init);
    })
  );
  return release;
}

describe('PXEDeviceClient', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the device and its events newest first', async () => {
    stub();
    await renderPage();

    const device = screen.getByTestId('pxe-device');
    expect(within(device).getByText('dev-1')).toBeDefined();
    expect(within(device).getByText('Installing')).toBeDefined();
    expect(within(device).getByText('image fetched')).toBeDefined();
    expect(within(device).getByText('1')).toBeDefined();
    expect(within(screen.getByTestId('pxe-enrolled')).getByText('Not enrolled')).toBeDefined();

    const events = screen.getByTestId('pxe-events');
    await within(events).findByText('INSTALL_STARTED');
    const rows = within(events).getAllByRole('row').slice(1);
    expect(rows[0].textContent).toContain('INSTALL_STARTED');
    expect(rows[0].textContent).toContain('mirror slow');
    expect(rows[1].textContent).toContain('PXE_BOOT_STARTED');
    expect(rows[1].textContent).toContain('Booting');
  });

  it('sets the state with a reason', async () => {
    const sent = stub({ [STATE_PATH]: ok({ status: { success: true } }) });
    await renderPage();

    fireEvent.change(screen.getByLabelText('State'), { target: { value: 'FAILED' } });
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'operator stop' } });
    fireEvent.click(screen.getByRole('button', { name: 'Set state' }));

    // The write waits for the confirm step.
    const confirm = await screen.findByTestId('pxe-device-confirm');
    expect(confirm.textContent).toContain('FAILED');
    expect(count(sent, STATE_PATH)).toBe(0);
    fireEvent.click(within(confirm).getByRole('button', { name: 'Confirm' }));

    await screen.findByText(/State updated/);
    const put = sent.find((r) => `${r.method} ${r.path}` === STATE_PATH);
    expect(put?.body).toEqual({ state: 'PROVISIONING_STATE_FAILED', reason: 'operator stop' });
    await waitFor(() => expect(count(sent, MAC_PATH)).toBe(2));
  });

  it('marks the device enrolled', async () => {
    const sent = stub({ [ENROLLED_PATH]: ok({ status: { success: true } }) });
    await renderPage();

    const button = screen.getByRole('button', { name: 'Mark enrolled' }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Certificate serial'), { target: { value: 'ab12cd' } });
    expect(button.disabled).toBe(false);
    fireEvent.click(button);

    // The write waits for the confirm step.
    const confirm = await screen.findByTestId('pxe-device-confirm');
    expect(confirm.textContent).toContain('ab12cd');
    expect(count(sent, ENROLLED_PATH)).toBe(0);
    fireEvent.click(within(confirm).getByRole('button', { name: 'Confirm' }));

    await screen.findByText(/Device enrolled/);
    const post = sent.find((r) => `${r.method} ${r.path}` === ENROLLED_PATH);
    expect(post?.body).toEqual({ certificateSerial: 'ab12cd' });
  });

  it('starts and stops the PXE service', async () => {
    const sent = stub({
      'POST /api/v1/pxe/start': ok({ status: { success: true } }),
      'POST /api/v1/pxe/stop': ok({ status: { success: true } }),
    });
    await renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Start PXE service' }));
    await screen.findByText(/PXE service started/);
    fireEvent.click(screen.getByRole('button', { name: 'Stop PXE service' }));

    // Stop waits for the confirm step.
    const confirm = await screen.findByTestId('pxe-device-confirm');
    expect(count(sent, 'POST /api/v1/pxe/stop')).toBe(0);
    fireEvent.click(within(confirm).getByRole('button', { name: 'Confirm' }));
    await screen.findByText(/PXE service stopped/);

    expect(count(sent, 'POST /api/v1/pxe/start')).toBe(1);
    expect(count(sent, 'POST /api/v1/pxe/stop')).toBe(1);
  });

  // Codex review 6207678459: Start stayed enabled while a confirmed Stop ran,
  // and its completion cleared the shared pending value, so the Stop confirm
  // became clickable again while its request was still running.
  it('keeps every write entry point disabled while a write is in flight', async () => {
    stub({
      'POST /api/v1/pxe/start': ok({ status: { success: true } }),
      'POST /api/v1/pxe/stop': ok({ status: { success: true } }),
    });
    const release = hold('POST /api/v1/pxe/stop');
    await renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Stop PXE service' }));
    const confirm = await screen.findByTestId('pxe-device-confirm');
    fireEvent.click(within(confirm).getByRole('button', { name: 'Confirm' }));

    const start = screen.getByRole('button', { name: 'Start PXE service' }) as HTMLButtonElement;
    await waitFor(() => expect(start.disabled).toBe(true));
    for (const name of ['Stop PXE service', 'Set state']) {
      expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true);
    }
    expect((within(confirm).getByRole('button', { name: 'Confirm' }) as HTMLButtonElement).disabled).toBe(true);

    release();
    await screen.findByText(/PXE service stopped/);
    await waitFor(() => expect(start.disabled).toBe(false));
  });

  // Codex review 6207678459: the Events card said "No events recorded."
  // while the first events read was still pending.
  it('shows the events as loading, not empty, until the events read answers', async () => {
    stub();
    const release = hold('GET /api/v1/pxe/devices/dev-1/events');
    await renderPage();

    const card = screen.getByTestId('pxe-events');
    await waitFor(() => expect(card.textContent).toContain('Loading events'));
    expect(card.textContent).not.toContain('No events recorded.');

    release();
    await within(card).findByText('INSTALL_STARTED');
  });

  it('says no events recorded only when the events read answers an empty list', async () => {
    stub({ [EVENTS_PATH]: ok({ events: [] }) });
    await renderPage();

    const card = screen.getByTestId('pxe-events');
    await waitFor(() => expect(card.textContent).toContain('No events recorded.'));
  });

  it('sends nothing when a confirm step is cancelled', async () => {
    const sent = stub({
      'POST /api/v1/pxe/stop': ok({ status: { success: true } }),
      [STATE_PATH]: ok({ status: { success: true } }),
      [ENROLLED_PATH]: ok({ status: { success: true } }),
    });
    await renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Stop PXE service' }));
    fireEvent.click(within(await screen.findByTestId('pxe-device-confirm')).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByTestId('pxe-device-confirm')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Set state' }));
    fireEvent.click(within(await screen.findByTestId('pxe-device-confirm')).getByRole('button', { name: 'Cancel' }));

    fireEvent.change(screen.getByLabelText('Certificate serial'), { target: { value: 'ab12cd' } });
    fireEvent.click(screen.getByRole('button', { name: 'Mark enrolled' }));
    fireEvent.click(within(await screen.findByTestId('pxe-device-confirm')).getByRole('button', { name: 'Cancel' }));

    expect(count(sent, 'POST /api/v1/pxe/stop')).toBe(0);
    expect(count(sent, STATE_PATH)).toBe(0);
    expect(count(sent, ENROLLED_PATH)).toBe(0);
  });

  it('offers only states UpdateState accepts, with a legal default', async () => {
    stub({});
    await renderPage();

    const picker = (await screen.findByLabelText('State')) as HTMLSelectElement;
    const offered = Array.from(picker.options).map((o) => o.value);
    for (const reserved of ['DISCOVERED', 'ENROLLED', 'AUTHORIZED', 'QUARANTINED']) {
      expect(offered).not.toContain(reserved);
    }
    expect(picker.value).toBe('BOOTING');
    expect(screen.getByText(/Retry, Set enrolled, Authorize and Quarantine/)).toBeTruthy();
  });

  it('toasts a refused state change', async () => {
    stub({ [STATE_PATH]: refused(409, 'pxe: transition INSTALLING -> AUTHORIZING not allowed') });
    await renderPage();

    fireEvent.change(screen.getByLabelText('State'), { target: { value: 'AUTHORIZING' } });
    fireEvent.click(screen.getByRole('button', { name: 'Set state' }));
    fireEvent.click(within(await screen.findByTestId('pxe-device-confirm')).getByRole('button', { name: 'Confirm' }));

    const toast = await screen.findByText(/pxe: transition INSTALLING -> AUTHORIZING not allowed/);
    expect(toast.getAttribute('data-variant')).toBe('destructive');
  });

  it('shows a refused device read', async () => {
    const sent = stub({ [MAC_PATH]: refused(404, 'pxe: device not found') });
    render(withControlPlane(<PXEDeviceClient />));

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('pxe: device not found');
    expect(screen.queryByTestId('pxe-state')).toBeNull();
    expect(count(sent, EVENTS_PATH)).toBe(0);
  });

  // platformd registers the PXE routes with no backend, so the capability
  // listing offers Start and Stop while every PXE call answers the
  // structured SERVICE_NOT_CONFIGURED 503 (Codex review 6207037960).
  it('withholds Start and Stop and shows PXE unavailable when the lookup answers SERVICE_NOT_CONFIGURED', async () => {
    const notConfigured: Answer = {
      status: 503,
      body: {
        code: 503,
        success: false,
        error: 'pxe service not configured',
        service: 'pxe',
        reason: 'SERVICE_NOT_CONFIGURED',
      },
    };
    const sent = stub({ [MAC_PATH]: notConfigured });
    render(withControlPlane(<PXEDeviceClient />));

    // While the SDK retries the 503, Start and Stop stay pending: the page
    // does not yet know whether PXE is available (Codex review 6207453965).
    const start = await screen.findByRole('button', { name: 'Start PXE service' });
    expect((start as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole('button', { name: 'Stop PXE service' }) as HTMLButtonElement).disabled).toBe(true);

    // The SDK retries a 503 three times with backoff (1 s, 2 s, 4 s) before
    // it hands the refusal to the page.
    await screen.findByTestId('pxe-not-configured', {}, { timeout: 15000 });
    expect(screen.queryByRole('button', { name: 'Start PXE service' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Stop PXE service' })).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(count(sent, EVENTS_PATH)).toBe(0);
  }, 20000);

  // The SDK's useApi keeps its last data when a later request fails: a
  // refused refresh withdraws the record, its writes and a pending confirm
  // (Codex review 6207453965).
  it('withdraws the device, its writes and a pending confirm when a refresh of the lookup fails', async () => {
    const routes: Record<string, Answer> = {
      'GET /api/v1/capabilities': caps(),
      [MAC_PATH]: DEVICE,
      [EVENTS_PATH]: EVENTS,
    };
    const sent = stubControlPlane(routes);
    await renderPage();
    fireEvent.click(screen.getByRole('button', { name: 'Set state' }));
    await screen.findByTestId('pxe-device-confirm');

    routes[MAC_PATH] = refused(404, 'pxe: device not found');
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));

    await screen.findByText('pxe: device not found');
    expect(screen.queryByTestId('pxe-device')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Set state' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Mark enrolled' })).toBeNull();
    expect(screen.queryByTestId('pxe-device-confirm')).toBeNull();
    expect(count(sent, STATE_PATH)).toBe(0);
  });

  it('shows a refused events read', async () => {
    stub({ [EVENTS_PATH]: refused(403, 'pxe: read scope required') });
    await renderPage();

    expect(screen.getByTestId('pxe-device')).toBeDefined();
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('pxe: read scope required');
  });

  it('reads no device on direct navigation when the server does not offer the MAC lookup', async () => {
    const sent = stub({ 'GET /api/v1/capabilities': caps(['GET /api/v1/pxe/devices/mac/{mac}']) });
    render(withControlPlane(<PXEDeviceClient />));

    const notice = await screen.findByTestId('pxe-device-unavailable');
    expect(notice.textContent).toContain('not-configured: pxe');
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await new Promise((r) => setTimeout(r, 50));

    expect(count(sent, MAC_PATH)).toBe(0);
    expect(count(sent, EVENTS_PATH)).toBe(0);
    expect(screen.queryByTestId('pxe-device')).toBeNull();
  });

  it('reads no events on direct navigation when the server does not offer the events read', async () => {
    const sent = stub({ 'GET /api/v1/capabilities': caps(['GET /api/v1/pxe/devices/{id}/events']) });
    await renderPage();

    const card = screen.getByTestId('pxe-events');
    await waitFor(() => expect(card.textContent).toContain('not-configured: pxe'));
    expect(card.textContent).not.toContain('No events recorded.');
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(count(sent, MAC_PATH)).toBe(2));

    expect(count(sent, EVENTS_PATH)).toBe(0);
  });

  it('withholds the device controls the server does not offer', async () => {
    stub({
      'GET /api/v1/capabilities': caps([
        'PUT /api/v1/pxe/devices/{id}/state',
        'POST /api/v1/pxe/devices/{id}/enrolled',
        'POST /api/v1/pxe/start',
        'POST /api/v1/pxe/stop',
      ]),
    });
    await renderPage();

    for (const name of ['Set state', 'Mark enrolled', 'Start PXE service', 'Stop PXE service']) {
      const button = (await screen.findByRole('button', { name })) as HTMLButtonElement;
      await waitFor(() => expect(button.getAttribute('title')).toBe('not-configured: pxe'));
      expect(button.getAttribute('data-capability-enabled')).toBe('false');
      expect(button.disabled).toBe(true);
    }
  });
});
