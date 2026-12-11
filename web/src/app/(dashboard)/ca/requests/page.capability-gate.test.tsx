// #2033 slice 6 (plan owner question 3): the server serves no CSR-request
// route, so the certificate requests page shows the shared "not enabled on
// this server" card with "not offered by this server" and no simulated
// Approve or Deny.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import CertificateRequestsPage from './page';

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));

describe('CertificateRequestsPage capability gate', () => {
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
});
