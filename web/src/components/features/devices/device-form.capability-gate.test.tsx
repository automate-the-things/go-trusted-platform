// #2033 slice 2: the register form's submit follows POST /api/v1/devices.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import { DeviceForm } from './device-form';

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: caps.capability }),
}));

const createOp = 'POST /api/v1/devices';
const reason = 'not-configured: device';

function submit() {
  return screen.getByRole('button', { name: 'Register Device' }) as HTMLButtonElement;
}

describe('DeviceForm capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
  });

  afterEach(() => {
    cleanup();
  });

  it('withholds Register Device while the create op is off', async () => {
    caps.capability.mockImplementation((op: string) =>
      op === createOp ? { enabled: false, reason } : { enabled: true },
    );
    const sent = stubControlPlane({});
    render(withControlPlane(<DeviceForm />));

    const b = submit();
    expect(b.disabled).toBe(true);
    expect(b.getAttribute('title')).toBe(reason);
    fireEvent.change(screen.getByPlaceholderText('SN123456789'), { target: { value: 'SN1' } });
    await act(async () => {
      fireEvent.submit(b.closest('form')!);
    });
    expect(sent.filter((r) => r.method === 'POST')).toEqual([]);
  });

  it('offers Register Device when the server does', () => {
    stubControlPlane({});
    render(withControlPlane(<DeviceForm />));

    const b = submit();
    expect(b.disabled).toBe(false);
    expect(b.hasAttribute('title')).toBe(false);
  });
});
