// #2033 slice 6 (plan owner question 3, Tenant 16:39Z ruling 3): the server
// serves no CSR-request route, so the certificate requests page is gated off:
// it shows the shared "not enabled on this server" card with "not offered by
// this server", no simulated Approve or Deny, and never a success toast.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import CertificateRequestsPage from './page';

const { toast, capability } = vi.hoisted(() => ({
  toast: vi.fn(),
  // A capabilities answer that lacks every CSR-request route.
  capability: vi.fn(() => ({ enabled: false, reason: 'not offered by this server' })),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/hooks/use-capabilities', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks/use-capabilities')>()),
  useCapabilities: () => ({ loading: false, error: undefined, capability }),
}));

describe('CertificateRequestsPage capability gate', () => {
  beforeEach(() => {
    toast.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('shows the not-offered state and no approve or deny control', () => {
    render(<CertificateRequestsPage />);

    const card = screen.getByTestId('ca-requests-not-enabled');
    expect(card.textContent).toContain('not enabled on this server');
    expect(card.textContent).toContain('not offered by this server');
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Deny/ })).toBeNull();
  });

  it('never shows a success toast', () => {
    render(<CertificateRequestsPage />);

    expect(screen.getByTestId('ca-requests-not-enabled')).toBeTruthy();
    expect(screen.queryAllByRole('button')).toEqual([]);
    expect(toast).not.toHaveBeenCalled();
  });
});
