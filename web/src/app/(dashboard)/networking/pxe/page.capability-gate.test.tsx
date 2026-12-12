// #2033 slice 5: the PXE page reads the capability gate. With the device list
// or status op off the server reason shows, nothing is read and the gateways
// that serve PXE are listed instead; Register follows the device create op.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PXEBootPage from './page';

const pxe = vi.hoisted(() => ({ listDevices: vi.fn(), getStatus: vi.fn(), registerDevice: vi.fn() }));
const gateways = vi.hoisted(() => vi.fn());

vi.mock('@/hooks', () => ({
  usePXE: () => pxe,
  useToast: () => ({ toast: vi.fn() }),
  useReportedGateways: (opts: { enabled?: boolean }) => {
    gateways(opts);
    return { gateways: [], isLoading: false };
  },
  useApi: (fn: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled === false) return { data: undefined, isLoading: false, error: null, refetch: vi.fn() };
    fn();
    return {
      data: { devices: [], status: { running: true } },
      isLoading: false,
      error: null,
      refetch: vi.fn(),
    };
  },
}));

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks/use-capabilities')>()),
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const listOp = 'GET /api/v1/pxe/devices';
const statusOp = 'GET /api/v1/pxe/status';
const createOp = 'POST /api/v1/pxe/devices';
const reason = 'not-configured: pxe';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

function openRegister() {
  fireEvent.click(button('Register Device'));
  fireEvent.change(screen.getByLabelText('MAC Address *'), { target: { value: 'aa:bb:cc:11:22:33' } });
  // RegisterDevice refuses a register without a port ID (#2062).
  fireEvent.change(screen.getByLabelText('Port ID *'), { target: { value: 'port-1' } });
}

describe('PXEBootPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    pxe.listDevices.mockReset();
    pxe.listDevices.mockResolvedValue({});
    pxe.getStatus.mockReset();
    pxe.getStatus.mockResolvedValue({});
    pxe.registerDevice.mockReset();
    pxe.registerDevice.mockResolvedValue({});
    gateways.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it.each([listOp, statusOp])('shows the reason and the reporting gateways when %s is off', (op) => {
    offOnly(op);
    render(<PXEBootPage />);

    expect(screen.getByTestId('pxe-not-enabled').textContent).toContain(reason);
    expect(screen.getByText('Reported Gateways')).toBeDefined();
    expect(gateways).toHaveBeenLastCalledWith({ enabled: true });
    expect(pxe.listDevices).not.toHaveBeenCalled();
    expect(pxe.getStatus).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<PXEBootPage />);

    expect(screen.queryByTestId('pxe-not-enabled')).toBeNull();
    expect(pxe.listDevices).not.toHaveBeenCalled();
    expect(pxe.getStatus).not.toHaveBeenCalled();
  });

  it('withholds Register while the device create op is off', () => {
    offOnly(createOp);
    render(<PXEBootPage />);

    // #2062: the form's opener is gated on the create op, so the form
    // (and its gated Register) is never reached.
    const register = button('Register Device');
    expect(register.disabled).toBe(true);
    expect(register.getAttribute('title')).toBe(reason);
    expect(register.getAttribute('data-capability-op')).toBe(createOp);
    fireEvent.click(register);
    expect(screen.queryByLabelText('MAC Address *')).toBeNull();
    expect(pxe.registerDevice).not.toHaveBeenCalled();
  });

  it('reads the devices and offers Register when the server does', () => {
    render(<PXEBootPage />);

    expect(pxe.listDevices).toHaveBeenCalled();
    expect(pxe.getStatus).toHaveBeenCalled();
    expect(screen.queryByTestId('pxe-not-enabled')).toBeNull();
    expect(gateways).toHaveBeenLastCalledWith({ enabled: false });

    openRegister();
    const register = button('Register');
    expect(register.disabled).toBe(false);
    expect(register.hasAttribute('title')).toBe(false);
  });
});
