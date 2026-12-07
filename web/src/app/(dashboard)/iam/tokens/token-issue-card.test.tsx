/**
 * TokenIssueCard: PlatformIAMService.CreateToken and RevokeToken
 * (POST /api/v1/iam/tokens, DELETE /api/v1/iam/tokens/{id}, row #2053).
 * The server answers both 501, so both controls are gated off with its reason.
 */
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  CREATE_TOKEN_OP,
  REVOKE_TOKEN_OP,
  TOKEN_ISSUE_UNAVAILABLE,
  TokenIssueCard,
} from './token-issue-card';

const caps = vi.hoisted(() => ({ loading: false, capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

describe('TokenIssueCard', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockReturnValue({ enabled: true });
  });

  afterEach(() => {
    cleanup();
  });

  it('names the server routes it gates', () => {
    expect(CREATE_TOKEN_OP).toBe('POST /api/v1/iam/tokens');
    expect(REVOKE_TOKEN_OP).toBe('DELETE /api/v1/iam/tokens/{id}');
  });

  it('switches both controls off with the server reason', () => {
    render(<TokenIssueCard />);

    const create = screen.getByRole('button', { name: 'Create token' }) as HTMLButtonElement;
    const revoke = screen.getByRole('button', { name: 'Revoke token' }) as HTMLButtonElement;
    for (const [button, op] of [
      [create, CREATE_TOKEN_OP],
      [revoke, REVOKE_TOKEN_OP],
    ] as const) {
      expect(button.disabled).toBe(true);
      expect(button.title).toBe(TOKEN_ISSUE_UNAVAILABLE);
      expect(button.getAttribute('data-capability-op')).toBe(op);
      expect(button.getAttribute('data-integration-gap')).toBe('true');
    }
    expect(screen.getByTestId('iam-token-issue-unavailable').textContent).toBe(TOKEN_ISSUE_UNAVAILABLE);
    expect(TOKEN_ISSUE_UNAVAILABLE).toMatch(/OIDC login flow/);
  });
});
