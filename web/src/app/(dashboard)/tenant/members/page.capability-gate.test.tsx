// #2033 slice 4: the members page reads the capability gate. With the tenant
// user list op off the server reason shows and nothing is requested; the role list
// is read only while the tenant role list op is on.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import MembersPage from './page';

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => ({ tenantId: 't-1', isLoading: false }),
}));

const iam = { listUsers: vi.fn(), listRoles: vi.fn(), assignRole: vi.fn(), deleteUser: vi.fn() };
vi.mock('@/hooks', () => ({
  useIAM: () => iam,
  useToast: () => ({ toast: vi.fn() }),
  useInvitation: () => ({ create: { mutateAsync: vi.fn(), isLoading: false } }),
  useApi: (fn: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled === false) return { data: undefined, isLoading: false, error: null, refetch: vi.fn() };
    fn();
    return { data: { users: [], roles: [] }, isLoading: false, error: null, refetch: vi.fn() };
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

const usersOp = 'GET /api/v1/iam/tenants/{tenant}/users';
const rolesOp = 'GET /api/v1/iam/tenants/{tenant}/roles';
const reason = 'not-configured: iam';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

describe('MembersPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    iam.listUsers.mockReset();
    iam.listUsers.mockResolvedValue({});
    iam.listRoles.mockReset();
    iam.listRoles.mockResolvedValue({});
  });

  afterEach(() => {
    cleanup();
  });

  it('shows the reason and reads nothing when the user list op is off', () => {
    offOnly(usersOp);
    render(<MembersPage />);

    expect(screen.getByTestId('members-not-enabled').textContent).toContain(reason);
    expect(iam.listUsers).not.toHaveBeenCalled();
    expect(iam.listRoles).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<MembersPage />);

    expect(screen.queryByTestId('members-not-enabled')).toBeNull();
    expect(iam.listUsers).not.toHaveBeenCalled();
    expect(iam.listRoles).not.toHaveBeenCalled();
  });

  it('skips the role list while the role list op is off', () => {
    offOnly(rolesOp);
    render(<MembersPage />);

    expect(iam.listUsers).toHaveBeenCalled();
    expect(iam.listRoles).not.toHaveBeenCalled();
  });

  it('reads the members and offers Invite Member when the server does', () => {
    render(<MembersPage />);

    expect(caps.capability).toHaveBeenCalledWith(usersOp);
    expect(iam.listUsers).toHaveBeenCalled();
    expect(iam.listRoles).toHaveBeenCalled();
    expect(screen.queryByTestId('members-not-enabled')).toBeNull();
    expect(screen.getByRole('button', { name: 'Invite Member' })).toBeTruthy();
  });
});
