// #2033 slice 4: the quotas page reads the capability gate. With the quota
// or usage get op off the server reason shows and nothing is requested; Edit
// limits follows the quota update op.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import TenantQuotasPage from './page';

vi.mock('next/navigation', () => ({
  usePathname: () => '/tenant/quotas',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => ({ tenantId: 't-1', isLoading: false }),
}));

const tenant = { getQuotas: vi.fn(), getUsage: vi.fn(), updateQuotas: vi.fn() };
vi.mock('@/hooks', () => ({
  useTenant: () => tenant,
  useToast: () => ({ toast: vi.fn() }),
  useApi: (fn: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled === false) return { data: undefined, isLoading: false, error: null, refetch: vi.fn() };
    fn();
    return {
      data: { compute: {}, network: {}, storage: {}, usage: { tenantId: 't-1' } },
      isLoading: false,
      error: null,
      refetch: vi.fn(),
    };
  },
  useMutation: () => ({ mutate: vi.fn(), isLoading: false }),
}));

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const quotasOp = 'GET /api/v1/tenants/{id}/quotas';
const usageOp = 'GET /api/v1/tenants/{id}/usage';
const updateOp = 'PUT /api/v1/tenants/{id}/quotas';
const reason = 'not-configured: tenants';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function editButton() {
  return screen.getByRole('button', { name: 'Edit limits' }) as HTMLButtonElement;
}

describe('TenantQuotasPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    tenant.getQuotas.mockReset();
    tenant.getQuotas.mockResolvedValue({});
    tenant.getUsage.mockReset();
    tenant.getUsage.mockResolvedValue({});
  });

  afterEach(() => {
    cleanup();
  });

  it.each([quotasOp, usageOp])('shows the reason and reads nothing when %s is off', (op) => {
    offOnly(op);
    render(<TenantQuotasPage />);

    expect(screen.getByTestId('quotas-not-enabled').textContent).toContain(reason);
    expect(tenant.getQuotas).not.toHaveBeenCalled();
    expect(tenant.getUsage).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<TenantQuotasPage />);

    expect(screen.queryByTestId('quotas-not-enabled')).toBeNull();
    expect(tenant.getQuotas).not.toHaveBeenCalled();
    expect(tenant.getUsage).not.toHaveBeenCalled();
  });

  it('withholds Edit limits while the quota update op is off', () => {
    offOnly(updateOp);
    render(<TenantQuotasPage />);

    const edit = editButton();
    expect(edit.disabled).toBe(true);
    expect(edit.getAttribute('title')).toBe(reason);
    expect(edit.getAttribute('data-capability-op')).toBe(updateOp);
  });

  it('reads the quotas and offers Edit limits when the server does', () => {
    render(<TenantQuotasPage />);

    expect(tenant.getQuotas).toHaveBeenCalledWith('t-1');
    expect(tenant.getUsage).toHaveBeenCalledWith('t-1');
    expect(screen.queryByTestId('quotas-not-enabled')).toBeNull();
    const edit = editButton();
    expect(edit.disabled).toBe(false);
    expect(edit.hasAttribute('title')).toBe(false);
  });
});
