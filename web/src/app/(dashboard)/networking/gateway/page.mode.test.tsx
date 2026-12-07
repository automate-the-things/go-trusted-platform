import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, ToastProbe, type Answer } from '@/test/control-plane-fetch';
import { PlatformClient, PlatformProvider } from 'trusted-platform-sdk';
import APIGatewayPage from './page';

// SetGatewayMode on the gateway page (#2051 slice 10): the operator picks
// the modes, confirms, and the page sends POST /api/v1/gateway/mode through
// GatewayService.setMode, behind the route's capability.

vi.mock('@/components/features/networking/gateway-snapshot-detail', () => ({
  GatewaySnapshotDetail: () => <div data-testid="snapshot-detail" />,
}));

const CAPS = 'GET /api/v1/capabilities';
const SET_MODE = 'POST /api/v1/gateway/mode';
const REASON = 'not-configured: gateway';

function caps(setModeEnabled: boolean): Answer {
  const capabilities = [
    setModeEnabled ? { op: SET_MODE, kind: 'route', enabled: true } : { op: SET_MODE, kind: 'route', enabled: false, reason: REASON },
  ];
  return ok({ capabilities, total: 1, enabled: setModeEnabled ? 1 : 0 });
}

const notConfigured: Answer = {
  status: 503,
  body: { code: 503, success: false, error: 'gateway not configured', reason: 'SERVICE_NOT_CONFIGURED', service: 'gateway' },
};

function routes(setModeEnabled = true, setMode: Answer = ok({ status: { success: true, message: 'modes applied' } })) {
  return {
    [CAPS]: caps(setModeEnabled),
    'GET /api/v1/gateway/status': notConfigured,
    'GET /api/v1/gateway/bgp/status': notConfigured,
    'GET /api/v1/gateway/bgp/prefixes': notConfigured,
    'GET /api/v1/gateway/ipam/pools': notConfigured,
    'GET /api/v1/gateway/snapshots': ok({ snapshots: [] }),
    [SET_MODE]: setMode,
  };
}

function renderPage() {
  const client = new PlatformClient({ baseUrl: 'https://control-plane.test/api', retry: { maxRetries: 0 } });
  render(
    <PlatformProvider client={client}>
      <APIGatewayPage />
      <ToastProbe />
    </PlatformProvider>,
  );
}

async function setModeButton(): Promise<HTMLButtonElement> {
  const button = (await screen.findByRole('button', { name: 'Set mode' })) as HTMLButtonElement;
  await waitFor(() => expect(button.getAttribute('data-capability-enabled')).not.toBeNull());
  return button;
}

describe('APIGatewayPage gateway mode', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('sends the picked modes as one bitmask after the operator confirms, and shows the server answer', async () => {
    const sent = stubControlPlane(routes());
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    const button = await setModeButton();
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('true'));
    expect(button.disabled).toBe(true); // nothing picked yet

    fireEvent.click(screen.getByLabelText('Overlay'));
    fireEvent.click(screen.getByLabelText('Transit'));
    expect(button.disabled).toBe(false);
    await act(async () => {
      fireEvent.click(button);
    });

    expect(confirm).toHaveBeenCalledWith(expect.stringContaining('OVERLAY, TRANSIT'));
    await waitFor(() => expect(sent.filter((r) => r.method === 'POST' && r.path === '/api/v1/gateway/mode')).toHaveLength(1));
    expect(sent.find((r) => r.path === '/api/v1/gateway/mode')?.body).toEqual({ modes: 5 });
    expect((await screen.findByTestId('gateway-mode-result')).textContent).toContain('modes applied');
  });

  it('sends nothing when the operator cancels the confirm step', async () => {
    const sent = stubControlPlane(routes());
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    renderPage();

    const button = await setModeButton();
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('true'));
    fireEvent.click(screen.getByLabelText('Edge'));
    await act(async () => {
      fireEvent.click(button);
    });

    expect(sent.filter((r) => r.path === '/api/v1/gateway/mode')).toEqual([]);
    expect(screen.queryByTestId('gateway-mode-result')).toBeNull();
  });

  it('says the gateway service is not configured when the write answers the typed 503', async () => {
    stubControlPlane(routes(true, notConfigured));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    const button = await setModeButton();
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('true'));
    fireEvent.click(screen.getByLabelText('Edge'));
    await act(async () => {
      fireEvent.click(button);
    });

    expect((await screen.findByTestId('gateway-mode-not-configured')).textContent).toContain('gateway not configured');
    expect(screen.queryByTestId('gateway-mode-error')).toBeNull();
  });

  it('shows a refused write as an error', async () => {
    stubControlPlane(routes(true, { status: 400, body: { code: 400, success: false, error: 'bad modes' } }));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    const button = await setModeButton();
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('true'));
    fireEvent.click(screen.getByLabelText('Overlay'));
    await act(async () => {
      fireEvent.click(button);
    });

    expect((await screen.findByTestId('gateway-mode-error')).textContent).toContain('bad modes');
  });

  it('keeps Set mode disabled with the server reason when the route is withheld', async () => {
    const sent = stubControlPlane(routes(false));
    renderPage();

    const button = await setModeButton();
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('false'));
    fireEvent.click(screen.getByLabelText('Overlay'));
    expect(button.disabled).toBe(true);
    expect(sent.filter((r) => r.path === '/api/v1/gateway/mode')).toEqual([]);
  });
});
