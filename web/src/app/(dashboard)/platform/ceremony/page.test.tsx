import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import * as React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import CeremonyPage from './page';

// #2042: the ceremony page mounts every ceremony card, so officers can claim
// their certificate and their share from the console.

// What the mocked cards saw: every refreshKey the status card rendered with,
// and how many times the claim-share card was mounted.
const seen = vi.hoisted(() => ({ refreshKeys: [] as unknown[], shareMounts: 0 }));

vi.mock('./ceremony-status-card', () => ({
  CeremonyStatusCard: ({ refreshKey, onRead }: { refreshKey?: unknown; onRead?: (read: unknown) => void }) => {
    seen.refreshKeys.push(refreshKey);
    return (
      <div data-testid="ceremony-status-card" data-refresh-key={String(refreshKey)}>
        <button
          type="button"
          onClick={() => onRead?.({ loading: false, status: { state: 'CEREMONY_STATE_COMPLETE' } })}
        >
          read complete
        </button>
      </div>
    );
  },
}));
vi.mock('./ceremony-init-card', () => ({
  CeremonyInitCard: ({ statusRead }: { statusRead?: unknown }) => (
    <div data-testid="ceremony-init-card" data-status-read={JSON.stringify(statusRead ?? null)} />
  ),
}));
vi.mock('./ceremony-sign-csr-card', () => ({
  CeremonySignCSRCard: () => <div data-testid="ceremony-sign-csr-card" />,
}));
vi.mock('./ceremony-claim-cert-card', () => ({
  CeremonyClaimCertCard: () => <div data-testid="ceremony-claim-cert-card" />,
}));
vi.mock('./ceremony-claim-share-card', () => ({
  CeremonyClaimShareCard: ({ onClaimed }: { onClaimed?: () => void }) => {
    React.useEffect(() => {
      seen.shareMounts += 1;
    }, []);
    return (
      <div data-testid="ceremony-claim-share-card">
        <button type="button" onClick={() => onClaimed?.()}>
          claimed
        </button>
      </div>
    );
  },
}));

describe('CeremonyPage', () => {
  afterEach(() => cleanup());

  it('mounts the status, init, sign-CSR, claim-certificate and claim-share cards', () => {
    render(<CeremonyPage />);
    for (const id of [
      'ceremony-status-card',
      'ceremony-init-card',
      'ceremony-sign-csr-card',
      'ceremony-claim-cert-card',
      'ceremony-claim-share-card',
    ]) {
      expect(screen.getByTestId(id)).toBeDefined();
    }
  });

  // Codex round 12: completing a share claim refreshes the status card, and
  // the claim-share card stays mounted so its one-time share stays on screen.
  it('refreshes the status card when a share claim completes', () => {
    seen.refreshKeys = [];
    seen.shareMounts = 0;
    render(<CeremonyPage />);
    const before = screen.getByTestId('ceremony-status-card').getAttribute('data-refresh-key');
    expect(seen.shareMounts).toBe(1);

    act(() => {
      fireEvent.click(screen.getByRole('button', { name: 'claimed' }));
    });

    const after = screen.getByTestId('ceremony-status-card').getAttribute('data-refresh-key');
    expect(after).not.toBe(before);
    expect(seen.shareMounts).toBe(1);
  });

  // Codex round 22 #6: the init card gets the status card's read, so it holds
  // Init until that read says the ceremony has not run; before any read
  // arrives the page passes a loading read, never none.
  it('hands the status read to the init card, loading until it arrives', () => {
    render(<CeremonyPage />);
    const card = () => JSON.parse(screen.getByTestId('ceremony-init-card').getAttribute('data-status-read') ?? 'null');
    expect(card()).toEqual({ loading: true });

    act(() => {
      fireEvent.click(screen.getByRole('button', { name: 'read complete' }));
    });

    expect(card()).toEqual({ loading: false, status: { state: 'CEREMONY_STATE_COMPLETE' } });
  });
});
