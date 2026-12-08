// #2033 slice 2: the devices list page reads the capability gate. With the
// list op off the server reason shows in place of the table and the list is
// never requested; Register Device follows POST /api/v1/devices.
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const { toast, deviceService, attestationService } = vi.hoisted(() => ({
  toast: vi.fn(),
  deviceService: { listDevices: vi.fn() },
  attestationService: { listDeviceReports: vi.fn() },
}));

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/hooks', async () => {
  const sdk = await import('trusted-platform-sdk');
  return {
    useApi: sdk.useApi,
    useDevice: () => deviceService,
    useAttestation: () => attestationService,
  };
});
vi.mock('@/components/features/devices/device-table', () => ({
  DeviceTable: () => <div data-testid="device-table" />,
}));
vi.mock('@/components/features/devices/device-serial-lookup', () => ({ DeviceSerialLookup: () => null }));
vi.mock('@/components/features/devices/device-form', () => ({ DeviceForm: () => null }));

import DevicesPage from './page';

const listOp = 'GET /api/v1/devices';
const createOp = 'POST /api/v1/devices';
const reason = 'not-configured: device';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

describe('DevicesPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    deviceService.listDevices.mockReset();
    deviceService.listDevices.mockResolvedValue({ devices: [] });
    attestationService.listDeviceReports.mockReset();
    attestationService.listDeviceReports.mockResolvedValue({ reports: [] });
  });

  afterEach(() => {
    cleanup();
  });

  it('shows the reason in place of the table and lists nothing when the list op is off', async () => {
    offOnly(listOp);
    render(<DevicesPage />);

    expect(screen.getByTestId('devices-not-enabled').textContent).toContain(reason);
    expect(screen.queryByTestId('device-table')).toBeNull();
    await new Promise((r) => setTimeout(r, 0));
    expect(deviceService.listDevices).not.toHaveBeenCalled();
  });

  it('calls nothing while the capabilities load', async () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<DevicesPage />);

    expect(screen.queryByTestId('devices-not-enabled')).toBeNull();
    expect(screen.queryByTestId('device-table')).toBeNull();
    await new Promise((r) => setTimeout(r, 0));
    expect(deviceService.listDevices).not.toHaveBeenCalled();
  });

  it('withholds Register Device while the create op is off', () => {
    offOnly(createOp);
    render(<DevicesPage />);

    const add = button('Register Device');
    expect(add.disabled).toBe(true);
    expect(add.getAttribute('title')).toBe(reason);
  });

  it('offers every control when the server does', async () => {
    render(<DevicesPage />);

    await waitFor(() => expect(screen.getByTestId('device-table')).toBeTruthy());
    expect(deviceService.listDevices).toHaveBeenCalled();
    expect(screen.queryByTestId('devices-not-enabled')).toBeNull();
    const add = button('Register Device');
    expect(add.disabled).toBe(false);
    expect(add.hasAttribute('title')).toBe(false);
  });
});
