// #2033 slice 4: the policy detail page reads the capability gate. With the
// tenant policy get op off the server reason shows and the policy is never
// requested; Delete follows the tenant policy delete op.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PolicyDetailClient from './policy-detail-client';

vi.mock('next/navigation', () => ({
  useParams: () => ({ name: 'allow-read' }),
  usePathname: () => '/iam/policies/allow-read',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => ({ tenantId: 't-1', isLoading: false }),
}));

const iam = { getPolicy: vi.fn(), deletePolicy: vi.fn() };
const mutate = vi.fn();
vi.mock('@/hooks', () => ({
  useIAM: () => iam,
  useToast: () => ({ toast: vi.fn() }),
  useApi: (fn: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled === false) return { data: undefined, isLoading: false, error: null };
    fn();
    return { data: { description: 'read only', priority: 1 }, isLoading: false, error: null };
  },
  useMutation: () => ({ mutate, isLoading: false }),
}));

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const getOp = 'GET /api/v1/iam/tenants/{tenant}/policies/{id}';
const deleteOp = 'DELETE /api/v1/iam/tenants/{tenant}/policies/{id}';
const reason = 'not-configured: iam';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function deleteButton() {
  return screen.getByRole('button', { name: 'Delete' }) as HTMLButtonElement;
}

describe('PolicyDetailClient capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    iam.getPolicy.mockReset();
    iam.getPolicy.mockResolvedValue({});
    mutate.mockReset();
    vi.stubGlobal('confirm', vi.fn(() => true));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the reason and reads nothing when the get op is off', () => {
    offOnly(getOp);
    render(<PolicyDetailClient />);

    expect(screen.getByTestId('policy-not-enabled').textContent).toContain(reason);
    expect(iam.getPolicy).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<PolicyDetailClient />);

    expect(screen.queryByTestId('policy-not-enabled')).toBeNull();
    expect(iam.getPolicy).not.toHaveBeenCalled();
  });

  it('withholds Delete while the delete op is off', () => {
    offOnly(deleteOp);
    render(<PolicyDetailClient />);

    const del = deleteButton();
    expect(del.disabled).toBe(true);
    expect(del.getAttribute('title')).toBe(reason);
    expect(del.getAttribute('data-capability-op')).toBe(deleteOp);
    fireEvent.click(del);
    expect(mutate).not.toHaveBeenCalled();
  });

  it('reads the policy and offers Delete when the server does', () => {
    render(<PolicyDetailClient />);

    expect(caps.capability).toHaveBeenCalledWith(getOp);
    expect(iam.getPolicy).toHaveBeenCalledWith('t-1', 'allow-read');
    expect(screen.queryByTestId('policy-not-enabled')).toBeNull();
    const del = deleteButton();
    expect(del.disabled).toBe(false);
    expect(del.hasAttribute('title')).toBe(false);
    fireEvent.click(del);
    expect(mutate).toHaveBeenCalledTimes(1);
  });
});
