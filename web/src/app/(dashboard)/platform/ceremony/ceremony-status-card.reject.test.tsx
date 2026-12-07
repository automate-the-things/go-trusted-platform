import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// A client whose status read rejects (not an { error } answer) must not
// leave the card on "Loading" for ever.
const { ceremony } = vi.hoisted(() => ({
  ceremony: { status: () => Promise.reject(new Error('network down')) },
}));
vi.mock('@/hooks/use-ceremony', () => ({ useCeremony: () => ceremony }));

import { CeremonyStatusCard } from './ceremony-status-card';

describe('CeremonyStatusCard with a rejecting client', () => {
  afterEach(() => {
    cleanup();
  });

  it('shows the rejection, not Loading', async () => {
    render(<CeremonyStatusCard />);

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toBe('Ceremony status unavailable: network down');
    expect(screen.queryByText('Loading ceremony status')).toBeNull();
  });
});
