import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { DeviceConfigLookup } from './device-config-lookup';

// #2049: the lookup page resolves the profile configured for a device from
// its EK serial or MAC address through DeviceService.findConfigForDevice,
// GET /device/profiles/find-config?ek_serial=...&mac=... The server answers
// 400 when both are empty, so Find stays disabled until one is filled.

const FIND_CONFIG_OP = 'GET /api/v1/device/profiles/find-config';
const FIND_CONFIG_PATH = 'GET /api/v1/device/profiles/find-config';

const PROFILE = { id: '9007199254740993', name: 'x10-worker', role: 'worker' };

function caps(off: string[] = []): Answer {
  const capabilities = [FIND_CONFIG_OP].map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: device' }
      : { op, kind: 'route', enabled: true }
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const button = () => screen.getByRole('button', { name: 'Find config' });

async function fill(label: string, value: string) {
  fireEvent.change(await screen.findByLabelText(label), { target: { value } });
}

async function press() {
  await waitFor(() => expect(button().hasAttribute('disabled')).toBe(false));
  await act(async () => {
    fireEvent.click(button());
  });
}

function renderCard() {
  render(withControlPlane(<DeviceConfigLookup op={FIND_CONFIG_OP} />));
}

describe('DeviceConfigLookup', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the resolved profile', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      // Keyed with its query: only a request carrying ek_serial and mac
      // under the server's names finds this answer.
      [`${FIND_CONFIG_PATH}?ek_serial=EK-1&mac=02%3A00%3A00%3A00%3A00%3A01`]: ok(PROFILE),
    });
    renderCard();

    await fill('EK serial', 'EK-1');
    await fill('Config MAC address', '02:00:00:00:00:01');
    await press();

    expect((await screen.findByTestId('config-profile-name')).textContent).toBe('x10-worker');
    expect(screen.getByTestId('config-lookup-result').textContent).toContain('9007199254740993');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/device/profiles/find-config')).toBe(true);
  });

  it('shows the miss text on a null result', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [`${FIND_CONFIG_PATH}?ek_serial=EK-NONE`]: ok(null),
    });
    renderCard();

    await fill('EK serial', 'EK-NONE');
    await press();

    expect((await screen.findByTestId('config-lookup-result')).textContent).toBe(
      'No profile is configured for this device'
    );
    expect(screen.queryByTestId('config-profile-name')).toBeNull();
  });

  it('shows the miss text on a 404', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [FIND_CONFIG_PATH]: refused(404, 'profile not found'),
    });
    renderCard();

    await fill('Config MAC address', '02:00:00:00:00:02');
    await press();

    expect((await screen.findByTestId('config-lookup-result')).textContent).toBe(
      'No profile is configured for this device'
    );
  });

  it('shows a refusal other than 404 as the server message', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [FIND_CONFIG_PATH]: refused(403, 'forbidden by policy'),
    });
    renderCard();

    await fill('EK serial', 'EK-1');
    await press();

    const result = await screen.findByTestId('config-lookup-result');
    expect(result.querySelector('.text-destructive')?.textContent).toBe('forbidden by policy');
  });

  it('keeps Find disabled with no identity', async () => {
    const sent = stubControlPlane({ 'GET /api/v1/capabilities': caps() });
    renderCard();

    await waitFor(() => expect(button().getAttribute('data-capability-enabled')).toBe('true'));
    expect(button().hasAttribute('disabled')).toBe(true);

    await fill('EK serial', '   ');
    expect(button().hasAttribute('disabled')).toBe(true);

    await fill('EK serial', 'EK-1');
    await waitFor(() => expect(button().hasAttribute('disabled')).toBe(false));
    expect(sent.some((r) => r.path === '/api/v1/device/profiles/find-config')).toBe(false);
  });

  it('withholds Find when the server does not offer it', async () => {
    const sent = stubControlPlane({ 'GET /api/v1/capabilities': caps([FIND_CONFIG_OP]) });
    renderCard();

    await fill('EK serial', 'EK-1');
    await waitFor(() => expect(button().getAttribute('title')).toBe('not-configured: device'));
    expect(button().hasAttribute('disabled')).toBe(true);
    expect(sent.some((r) => r.path === '/api/v1/device/profiles/find-config')).toBe(false);
  });
});
