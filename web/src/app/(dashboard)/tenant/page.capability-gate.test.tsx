// #2033 slice 4: the tenant page reads the capability gate. With the tenant
// get op off the server reason shows and the tenant is never requested.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import TenantPage from './page';

vi.mock('next/navigation', () => ({
  usePathname: () => '/tenant',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => ({ tenantId: 't-1', isLoading: false }),
}));

const tenantService = { getTenant: vi.fn(), createInitialAdminInvitation: vi.fn() };
const iam = { listUsers: vi.fn() };
vi.mock('@/hooks', () => ({
  useTenant: () => tenantService,
  useIAM: () => iam,
  useToast: () => ({ toast: vi.fn() }),
  useApi: (fn: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled === false) return { data: undefined, isLoading: false, error: null, refetch: vi.fn() };
    fn();
    return {
      data: { tenant: { id: 't-1', name: 'acme' }, users: [] },
      isLoading: false,
      error: null,
      refetch: vi.fn(),
    };
  },
}));

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
// The tenant directory card (#2067) reads through its own SDK hook and has
// its own tests; this gate test covers the page's tenant read.
vi.mock('@/components/features/tenant/tenant-directory-card', () => ({
  TenantDirectoryCard: () => null,
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const getOp = 'GET /api/v1/tenants/{id}';
const reason = 'not-configured: tenants';

describe('TenantPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    tenantService.getTenant.mockReset();
    tenantService.getTenant.mockResolvedValue({});
    iam.listUsers.mockReset();
    iam.listUsers.mockResolvedValue({});
  });

  afterEach(() => {
    cleanup();
  });

  it('shows the reason and reads nothing when the get op is off', () => {
    caps.capability.mockImplementation((op: string) =>
      op === getOp ? { enabled: false, reason } : { enabled: true },
    );
    render(<TenantPage />);

    expect(screen.getByTestId('tenant-not-enabled').textContent).toContain(reason);
    expect(tenantService.getTenant).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<TenantPage />);

    expect(screen.queryByTestId('tenant-not-enabled')).toBeNull();
    expect(tenantService.getTenant).not.toHaveBeenCalled();
  });

  it('reads the tenant when the server serves it', () => {
    render(<TenantPage />);

    expect(caps.capability).toHaveBeenCalledWith(getOp);
    expect(tenantService.getTenant).toHaveBeenCalledWith('t-1');
    expect(screen.queryByTestId('tenant-not-enabled')).toBeNull();
  });
});
