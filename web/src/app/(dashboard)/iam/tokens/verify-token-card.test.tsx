/**
 * VerifyTokenCard: PlatformIAMService.VerifyToken through
 * POST /api/v1/iam/tokens/verify (row #2053).
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { VerifyTokenCard } from './verify-token-card';

const caps = vi.hoisted(() => ({ loading: false, capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const h = vi.hoisted(() => ({ iam: { verifyToken: vi.fn() } }));
vi.mock('@/hooks', () => ({
  useIAM: () => h.iam,
}));

const verifyOp = 'POST /api/v1/iam/tokens/verify';

function verify(token: string) {
  fireEvent.change(screen.getByLabelText('Token to verify'), { target: { value: token } });
  fireEvent.click(screen.getByRole('button', { name: 'Verify token' }));
}

describe('VerifyTokenCard', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockReturnValue({ enabled: true });
    h.iam.verifyToken.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('shows the claims of a valid token', async () => {
    h.iam.verifyToken.mockResolvedValue({
      success: true,
      data: {
        valid: true,
        userId: 'svc-a',
        tenantId: 'acme',
        scopes: ['iam:read'],
        roles: ['admin'],
        expiresAt: 1893456000,
        timestamp: '',
      },
    });
    render(<VerifyTokenCard />);
    verify('  tok-1 ');

    const verdict = await screen.findByTestId('iam-token-verdict');
    expect(h.iam.verifyToken).toHaveBeenCalledWith({ token: 'tok-1' });
    expect(verdict.textContent).toContain('Valid token');
    expect(verdict.textContent).not.toContain('Invalid');
    expect(verdict.textContent).toContain('svc-a');
    expect(verdict.textContent).toContain('acme');
    expect(verdict.textContent).toContain('iam:read');
    expect(verdict.textContent).toContain('admin');
  });

  it('shows an invalid verdict with its reason', async () => {
    h.iam.verifyToken.mockResolvedValue({
      success: true,
      data: { valid: false, reason: 'expired', timestamp: '' },
    });
    render(<VerifyTokenCard />);
    verify('tok-2');
    const verdict = await screen.findByTestId('iam-token-verdict');
    expect(verdict.textContent).toContain('Invalid token');
    expect(verdict.textContent).toContain('expired');
  });

  it('reports an error response', async () => {
    h.iam.verifyToken.mockResolvedValue({
      success: false,
      error: { code: 'SERVICE_UNAVAILABLE', message: 'token verifier not configured', status: 503 },
    });
    render(<VerifyTokenCard />);
    verify('tok-3');
    const err = await screen.findByTestId('iam-token-verify-error');
    expect(err.textContent).toContain('token verifier not configured');
    expect(screen.queryByTestId('iam-token-verdict')).toBeNull();
  });

  it('does not verify an empty token', async () => {
    render(<VerifyTokenCard />);
    verify('   ');
    await waitFor(() => expect(h.iam.verifyToken).not.toHaveBeenCalled());
  });

  it('gates the control on the verify op', () => {
    caps.capability.mockImplementation((op: string) =>
      op === verifyOp ? { enabled: false, reason: 'not-configured: iam' } : { enabled: true },
    );
    render(<VerifyTokenCard />);
    const button = screen.getByRole('button', { name: 'Verify token' }) as HTMLButtonElement;
    expect(button.getAttribute('data-capability-op')).toBe(verifyOp);
    expect(button.disabled).toBe(true);
  });
});
