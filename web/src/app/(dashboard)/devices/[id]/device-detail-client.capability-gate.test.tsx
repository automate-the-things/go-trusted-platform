// #2033 slice 2: the device detail page reads the capability gate. With the
// get op off the server reason shows and the device is never requested;
// Enable and Disable follow their lifecycle ops, Delete follows DELETE.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import DeviceDetailPage from './device-detail-client';

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

vi.mock('next/navigation', () => ({
  useParams: () => ({ id: '7' }),
  usePathname: () => '/devices/7',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

const getOp = 'GET /api/v1/devices/{id:[0-9]+}';
const enableOp = 'POST /api/v1/devices/{id:[0-9]+}/enable';
const disableOp = 'POST /api/v1/devices/{id:[0-9]+}/disable';
const deleteOp = 'DELETE /api/v1/devices/{id:[0-9]+}';
const reason = 'not-configured: device';

function storedDevice(state: string): Answer {
  return ok({ id: 7, serial: 'node-07', model: 'X10', state, created_at: '2026-10-01T00:00:00Z' });
}

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

async function renderPage() {
  render(withControlPlane(<DeviceDetailPage />));
  await screen.findByRole('heading', { level: 1, name: 'node-07' });
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

describe('DeviceDetailPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    vi.stubGlobal('confirm', vi.fn(() => true));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the reason and reads nothing when the get op is off', async () => {
    offOnly(getOp);
    const sent = stubControlPlane({ 'GET /api/v1/devices/7': storedDevice('attested') });
    render(withControlPlane(<DeviceDetailPage />));

    expect((await screen.findByTestId('device-not-enabled')).textContent).toContain(reason);
    expect(screen.queryByText('Device not found')).toBeNull();
    expect(sent.some((r) => r.path === '/api/v1/devices/7')).toBe(false);
  });

  it('reads nothing while the capabilities load', async () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    const sent = stubControlPlane({ 'GET /api/v1/devices/7': storedDevice('attested') });
    render(withControlPlane(<DeviceDetailPage />));

    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
    expect(screen.queryByTestId('device-not-enabled')).toBeNull();
    expect(sent.some((r) => r.path === '/api/v1/devices/7')).toBe(false);
  });

  it('withholds Disable while the disable op is off', async () => {
    offOnly(disableOp);
    const sent = stubControlPlane({ 'GET /api/v1/devices/7': storedDevice('attested') });
    await renderPage();

    const b = button('Disable');
    expect(b.disabled).toBe(true);
    expect(b.getAttribute('title')).toBe(reason);
    await act(async () => {
      fireEvent.click(b);
    });
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('withholds Enable while the enable op is off', async () => {
    offOnly(enableOp);
    stubControlPlane({ 'GET /api/v1/devices/7': storedDevice('suspended') });
    await renderPage();

    const b = button('Enable');
    expect(b.disabled).toBe(true);
    expect(b.getAttribute('title')).toBe(reason);
  });

  it('withholds Delete while the delete op is off', async () => {
    offOnly(deleteOp);
    const sent = stubControlPlane({ 'GET /api/v1/devices/7': storedDevice('attested') });
    await renderPage();

    const del = button('Delete');
    expect(del.disabled).toBe(true);
    expect(del.getAttribute('title')).toBe(reason);
    await act(async () => {
      fireEvent.click(del);
    });
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
  });

  it('offers every control when the server does', async () => {
    stubControlPlane({ 'GET /api/v1/devices/7': storedDevice('attested') });
    await renderPage();

    expect(screen.queryByTestId('device-not-enabled')).toBeNull();
    for (const name of ['Disable', 'Delete']) {
      const b = button(name);
      expect(b.disabled).toBe(false);
      expect(b.hasAttribute('title')).toBe(false);
    }
  });
});
