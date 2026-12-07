// #2033 slice 5: with the zone list op off the zones page shows the shared
// "not enabled on this server" card with the server reason and reads nothing.
// The write gates are covered by page.gating.test.tsx (#2065).
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ZonesPage from './page';

const sdn = vi.hoisted(() => ({ listNetworkZones: vi.fn() }));
vi.mock('@/hooks', () => ({ useSDN: () => sdn }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const listOp = 'GET /api/v1/sdn/zones';
const reason = 'not-configured: sdn';

describe('ZonesPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    sdn.listNetworkZones.mockReset();
    sdn.listNetworkZones.mockResolvedValue({ success: true, data: { zones: [] } });
  });

  afterEach(() => {
    cleanup();
  });

  it('shows the not-enabled state and reads nothing when the list op is off', () => {
    caps.capability.mockImplementation((op: string) =>
      op === listOp ? { enabled: false, reason } : { enabled: true },
    );
    render(<ZonesPage />);

    const card = screen.getByTestId('zones-not-enabled');
    expect(card.textContent).toContain('not enabled on this server');
    expect(card.textContent).toContain(reason);
    expect(sdn.listNetworkZones).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<ZonesPage />);

    expect(screen.queryByTestId('zones-not-enabled')).toBeNull();
    expect(sdn.listNetworkZones).not.toHaveBeenCalled();
  });

  it('reads the zones when the server offers the list', () => {
    render(<ZonesPage />);

    expect(screen.queryByTestId('zones-not-enabled')).toBeNull();
    expect(sdn.listNetworkZones).toHaveBeenCalled();
  });
});
