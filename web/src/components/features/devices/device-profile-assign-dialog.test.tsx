import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }), usePathname: () => '/devices/profiles' }));

import { DeviceProfileAssignDialog } from './device-profile-assign-dialog';

// #2049 slice 5: Assign to device on the profiles page sends the filled
// identity through the SDK DeviceService assignProfileToDevice, the profile id
// in the path only, gated on the server's assign route.

const OP = 'POST /api/v1/device/profiles/{id:[0-9]+}/assign';

const PROFILE = { id: '5', name: 'edge-node', model: 'r650', role: 'server' };

function caps(off: string[] = []): Answer {
  const capabilities = [OP].map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: device' }
      : { op, kind: 'route', enabled: true }
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function routes(overrides: Record<string, Answer> = {}): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(),
    ...overrides,
  };
}

const button = (name: string) => screen.getByRole('button', { name });

async function fill(label: string, value: string) {
  fireEvent.change(await screen.findByLabelText(label), { target: { value } });
}

async function press(name: string) {
  await waitFor(() => expect(button(name).hasAttribute('disabled')).toBe(false));
  await act(async () => {
    fireEvent.click(button(name));
  });
}

describe('DeviceProfileAssignDialog', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('sends the filled identity and the profile id as a string', async () => {
    const onAssigned = vi.fn();
    const onOpenChange = vi.fn();
    const sent = stubControlPlane(routes({ 'POST /api/v1/device/profiles/5/assign': ok({ profile: PROFILE }) }));
    render(
      withControlPlane(
        <DeviceProfileAssignDialog profile={PROFILE as never} open onOpenChange={onOpenChange} onAssigned={onAssigned} />
      )
    );

    await fill('EK serial', 'EK-0001');
    await fill('MAC address', 'aa:bb:cc:dd:ee:ff');
    await press('Assign');

    await waitFor(() => expect(onAssigned).toHaveBeenCalled());
    expect(onOpenChange).toHaveBeenCalledWith(false);
    const post = sent.find((r) => r.method === 'POST' && r.path === '/api/v1/device/profiles/5/assign');
    expect(post).toBeDefined();
    expect(post?.body).toEqual({ ek_serial: 'EK-0001', mac_address: 'aa:bb:cc:dd:ee:ff' });
  });

  it('keeps Assign disabled with no identity', async () => {
    const sent = stubControlPlane(routes());
    render(withControlPlane(<DeviceProfileAssignDialog profile={PROFILE as never} open onOpenChange={vi.fn()} />));

    await fill('Device ID', '   ');
    await waitFor(() => expect(button('Assign').getAttribute('data-capability-enabled')).toBe('true'));
    expect(button('Assign').hasAttribute('disabled')).toBe(true);
    await fill('Device ID', '42');
    await waitFor(() => expect(button('Assign').hasAttribute('disabled')).toBe(false));
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('withholds Assign when the server does not offer the assign route', async () => {
    const sent = stubControlPlane(routes({ 'GET /api/v1/capabilities': caps([OP]) }));
    render(withControlPlane(<DeviceProfileAssignDialog profile={PROFILE as never} open onOpenChange={vi.fn()} />));

    await fill('EK serial', 'EK-0001');
    await waitFor(() => expect(button('Assign').getAttribute('title')).toBe('not-configured: device'));
    expect(button('Assign').hasAttribute('disabled')).toBe(true);
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('shows a refused assign as the server message and does not call onAssigned', async () => {
    const onAssigned = vi.fn();
    stubControlPlane(routes({ 'POST /api/v1/device/profiles/5/assign': refused(400, 'device identity required') }));
    render(
      withControlPlane(
        <DeviceProfileAssignDialog profile={PROFILE as never} open onOpenChange={vi.fn()} onAssigned={onAssigned} />
      )
    );

    await fill('Device ID', '42');
    await press('Assign');

    const toast = await screen.findByTestId('toast');
    expect(toast.getAttribute('data-variant')).toBe('destructive');
    expect(toast.textContent).toContain('device identity required');
    expect(onAssigned).not.toHaveBeenCalled();
  });
});
