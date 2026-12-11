import { act, cleanup, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const h = vi.hoisted(() => ({
  toast: vi.fn(),
  device: {
    enableDevice: vi.fn(),
    disableDevice: vi.fn(),
  },
}));

vi.mock('trusted-platform-sdk', async (importOriginal) => ({
  ...(await importOriginal<typeof import('trusted-platform-sdk')>()),
  useDevice: () => h.device,
}));

vi.mock('./use-toast', () => ({ useToast: () => ({ toast: h.toast }) }));

import { useDeviceToggle } from './use-device-toggle';

// The services answer in the SDK's ApiResponse envelope, as the real client does.
const LIFECYCLE = {
  device_id: '42',
  state: 'quarantined',
  previous_state: 'suspended',
  reattestation_requested: true,
};

beforeEach(() => {
  h.toast.mockReset();
  h.device.enableDevice.mockReset();
  h.device.disableDevice.mockReset();
});

afterEach(() => {
  cleanup();
});

describe('useDeviceToggle', () => {
  it('sends Enable to enableDevice, toasts the re-attestation and re-reads', async () => {
    h.device.enableDevice.mockResolvedValue({ data: LIFECYCLE });
    const onChanged = vi.fn();
    const { result } = renderHook(() => useDeviceToggle(onChanged));

    await act(async () => {
      await result.current.mutateAsync({ id: '42', toggle: 'enable' });
    });

    expect(h.device.enableDevice).toHaveBeenCalledWith('42');
    expect(h.device.disableDevice).not.toHaveBeenCalled();
    expect(h.toast).toHaveBeenCalledWith({
      title: 'Device enabled',
      description:
        'Device re-admitted to quarantine; re-attestation was requested and a passing verdict restores it.',
    });
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it('sends Disable to disableDevice and toasts the blocked port', async () => {
    h.device.disableDevice.mockResolvedValue({ data: LIFECYCLE });
    const onChanged = vi.fn();
    const { result } = renderHook(() => useDeviceToggle(onChanged));

    await act(async () => {
      await result.current.mutateAsync({ id: '7', toggle: 'disable' });
    });

    expect(h.device.disableDevice).toHaveBeenCalledWith('7');
    expect(h.device.enableDevice).not.toHaveBeenCalled();
    expect(h.toast).toHaveBeenCalledWith({
      title: 'Device disabled',
      description: 'Device disabled: its switch port is blocked.',
    });
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it('shows a refusal as a destructive toast with the server reason and does not re-read', async () => {
    h.device.enableDevice.mockRejectedValue(new Error('device is revoked'));
    const onChanged = vi.fn();
    const { result } = renderHook(() => useDeviceToggle(onChanged));

    await act(async () => {
      await result.current.mutateAsync({ id: '9', toggle: 'enable' }).catch(() => undefined);
    });

    expect(h.toast).toHaveBeenCalledWith({
      title: 'Enable refused',
      description: 'device is revoked',
      variant: 'destructive',
    });
    expect(onChanged).not.toHaveBeenCalled();
  });
});
