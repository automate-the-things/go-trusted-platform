// #2033 slice 3: the issue form's submit follows POST /api/v1/idevid/generate,
// the first route the issue flow requests.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: caps.capability }),
}));

const { toast, idevid, device } = vi.hoisted(() => ({
  toast: vi.fn(),
  idevid: { generateIDevID: vi.fn(), createIDevIDCSR: vi.fn() },
  device: { listDevices: vi.fn() },
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/hooks', async () => {
  const sdk = await import('trusted-platform-sdk');
  return {
    useMutation: sdk.useMutation,
    useIDevID: () => idevid,
    useDevice: () => device,
  };
});

import { IDevIDForm } from './idevid-form';

const issueOp = 'POST /api/v1/idevid/generate';
const reason = 'not-configured: idevid';

function submit() {
  return screen.getByRole('button', { name: 'Issue Certificate' }) as HTMLButtonElement;
}

describe('IDevIDForm capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    device.listDevices.mockReset();
    device.listDevices.mockResolvedValue({ data: { devices: [] } });
  });

  afterEach(() => {
    cleanup();
  });

  it('withholds Issue Certificate while the issue op is off', () => {
    caps.capability.mockImplementation((op: string) =>
      op === issueOp ? { enabled: false, reason } : { enabled: true },
    );
    render(<IDevIDForm />);

    const b = submit();
    expect(b.disabled).toBe(true);
    expect(b.getAttribute('title')).toBe(reason);
  });

  it('offers Issue Certificate when the server does', () => {
    render(<IDevIDForm />);

    const b = submit();
    expect(b.disabled).toBe(false);
    expect(b.hasAttribute('title')).toBe(false);
  });
});
