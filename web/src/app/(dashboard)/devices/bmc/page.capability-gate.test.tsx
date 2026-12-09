// #2033 slice 3: the BMC page reads GET /api/v1/bmc/{profileID}/system-info
// for its own not-enabled state: with it off the server reason shows in place
// of the cards, so no card requests anything.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

vi.mock('@/components/features/bmc/bmc-system-card', () => ({
  BMCSystemCard: () => <div data-testid="bmc-cards" />,
}));
vi.mock('@/components/features/bmc/bmc-power-card', () => ({ BMCPowerCard: () => null }));
vi.mock('@/components/features/bmc/bmc-boot-media-card', () => ({ BMCBootMediaCard: () => null }));
vi.mock('@/components/features/bmc/bmc-provision-card', () => ({ BMCProvisionCard: () => null }));
vi.mock('@/components/features/bmc/bmc-sensors-card', () => ({ BMCSensorsCard: () => null }));
vi.mock('@/components/features/bmc/bmc-users-card', () => ({ BMCUsersCard: () => null }));
vi.mock('@/components/features/bmc/bmc-web-cert-card', () => ({ BMCWebCertCard: () => null }));

import BMCPage from './page';

const systemOp = 'GET /api/v1/bmc/{profileID:[0-9]+}/system-info';
const reason = 'not-configured: bmc';

function enterProfile(id: string) {
  fireEvent.change(screen.getByLabelText('BMC profile ID'), { target: { value: id } });
}

describe('BMCPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
  });

  afterEach(() => {
    cleanup();
  });

  it('shows the reason in place of the cards when the system-info op is off', () => {
    caps.capability.mockImplementation((op: string) =>
      op === systemOp ? { enabled: false, reason } : { enabled: true },
    );
    render(<BMCPage />);

    expect(screen.getByTestId('bmc-not-enabled').textContent).toContain(reason);
    expect(screen.queryByLabelText('BMC profile ID')).toBeNull();
    expect(screen.queryByTestId('bmc-cards')).toBeNull();
  });

  it('renders no cards while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<BMCPage />);

    expect(screen.queryByTestId('bmc-not-enabled')).toBeNull();
    expect(screen.queryByLabelText('BMC profile ID')).toBeNull();
    expect(screen.queryByTestId('bmc-cards')).toBeNull();
  });

  it('renders the cards for a profile when the server offers BMC', () => {
    render(<BMCPage />);
    enterProfile('3');

    expect(screen.getByTestId('bmc-cards')).toBeTruthy();
    expect(screen.queryByTestId('bmc-not-enabled')).toBeNull();
  });
});
