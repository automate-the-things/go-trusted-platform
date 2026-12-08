import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { withControlPlane } from '@/test/control-plane-fetch';
import DataKeysPage from './page';

// The data-keys page reads the capability gate: when the server offers
// neither GenerateDataKey nor GenerateWrappedDataKey it shows the
// not-enabled card instead of two cards whose buttons can never work.

const offered = vi.hoisted(() => ({ ops: new Set<string>(), loading: false }));

vi.mock('@/hooks/use-capabilities', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks/use-capabilities')>()),
  useCapabilities: () => ({
    loading: offered.loading,
    error: undefined,
    capability: (op: string) =>
      offered.ops.has(op) ? { enabled: true } : { enabled: false, reason: 'off on this server' },
  }),
}));

describe('DataKeysPage capability gate', () => {
  afterEach(() => {
    cleanup();
    offered.ops = new Set();
    offered.loading = false;
  });

  it('shows the not-enabled card when neither data-key op is offered', () => {
    render(withControlPlane(<DataKeysPage />));
    expect(screen.getByTestId('kms-data-keys-not-enabled')).toBeTruthy();
    expect(screen.getByText('off on this server')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Generate wrapped data key' })).toBeNull();
  });

  it('shows the cards when one data-key op is offered', () => {
    offered.ops = new Set(['POST /api/v1/kms/data-keys/wrapped']);
    render(withControlPlane(<DataKeysPage />));
    expect(screen.queryByTestId('kms-data-keys-not-enabled')).toBeNull();
    expect(screen.getByRole('button', { name: 'Generate wrapped data key' })).toBeTruthy();
  });

  it('shows the cards, not the not-enabled card, while the capabilities load', () => {
    offered.loading = true;
    render(withControlPlane(<DataKeysPage />));
    expect(screen.queryByTestId('kms-data-keys-not-enabled')).toBeNull();
  });
});
