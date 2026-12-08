// #2053: the group detail page edits the group (UpdateGroup, PUT
// /iam/tenants/{tenant}/groups/{id}). Edit opens a form on the current name
// and description; Save sends iam.updateGroup and reads the group again. The
// control is gated on the PUT op, and an empty or unchanged form sends nothing.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import GroupDetailClient from './group-detail-client';

const router = { push: vi.fn(), back: vi.fn() };
vi.mock('next/navigation', () => ({
  useParams: () => ({ id: 'g1' }),
  usePathname: () => '/iam/groups/g1',
  useRouter: () => router,
}));

vi.mock('@/utils/dynamic-route', () => ({
  resolveDynamicId: () => 'g1',
}));

const authResult = { tenantId: 't-1', isLoading: false };
vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => authResult,
}));

const caps = vi.hoisted(() => ({ loading: false, capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const h = vi.hoisted(() => ({
  toast: vi.fn(),
  refetch: vi.fn(),
  iam: {
    getGroup: vi.fn(),
    deleteGroup: vi.fn(),
    updateGroup: vi.fn(),
    addGroupMember: vi.fn(),
    removeGroupMember: vi.fn(),
  },
}));
vi.mock('@/hooks', async () => ({
  useIAM: () => h.iam,
  useToast: () => ({ toast: h.toast }),
  useApi: (fetcher: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled !== false) {
      fetcher();
    }
    return {
      data: { id: 'g1', tenant_id: 't-1', name: 'admins', description: 'ops team', members: [] },
      loading: false,
      isLoading: false,
      error: null,
      refetch: h.refetch,
    };
  },
  useMutation: (await vi.importActual<typeof import('trusted-platform-sdk')>('trusted-platform-sdk'))
    .useMutation,
}));

const updateOp = 'PUT /api/v1/iam/tenants/{tenant}/groups/{id}';
const reason = 'not-configured: iam';

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

function field(label: string) {
  return screen.getByLabelText(label) as HTMLInputElement;
}

describe('GroupDetailClient edit', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    h.iam.updateGroup.mockReset().mockResolvedValue({ success: true, data: {} });
    h.refetch.mockReset();
    h.toast.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('Edit opens the form on the current name and description', () => {
    render(<GroupDetailClient />);

    const edit = button('Edit');
    expect(edit.getAttribute('data-capability-op')).toBe(updateOp);
    expect(edit.getAttribute('data-capability-enabled')).toBe('true');
    expect(screen.queryByLabelText('Group name')).toBeNull();
    fireEvent.click(edit);

    expect(field('Group name').value).toBe('admins');
    expect(field('Group description').value).toBe('ops team');
  });

  it('Save sends the edited group and reads it again', async () => {
    render(<GroupDetailClient />);
    fireEvent.click(button('Edit'));

    fireEvent.change(field('Group name'), { target: { value: 'operators' } });
    fireEvent.change(field('Group description'), { target: { value: 'on call' } });
    fireEvent.click(button('Save'));

    await waitFor(() =>
      expect(h.iam.updateGroup).toHaveBeenCalledWith({
        tenantId: 't-1',
        groupId: 'g1',
        name: 'operators',
        description: 'on call',
      }),
    );
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
    expect(h.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Group updated' }));
    expect(screen.queryByLabelText('Group name')).toBeNull();
  });

  it('an empty or unchanged form sends nothing', async () => {
    render(<GroupDetailClient />);
    fireEvent.click(button('Edit'));

    expect(button('Save').disabled).toBe(true);
    fireEvent.change(field('Group name'), { target: { value: '   ' } });
    expect(button('Save').disabled).toBe(true);
    fireEvent.click(button('Save'));
    await new Promise((r) => setTimeout(r, 0));
    expect(h.iam.updateGroup).not.toHaveBeenCalled();
  });

  it('an error answer is reported and keeps the form open', async () => {
    h.iam.updateGroup.mockResolvedValue({ success: false, error: { status: 400, message: 'bad name' } });
    render(<GroupDetailClient />);
    fireEvent.click(button('Edit'));

    fireEvent.change(field('Group name'), { target: { value: 'operators' } });
    fireEvent.click(button('Save'));

    await waitFor(() =>
      expect(h.toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to update group', description: 'bad name' }),
      ),
    );
    expect(h.refetch).not.toHaveBeenCalled();
    expect(field('Group name').value).toBe('operators');
  });

  it('withholds Edit while its op is off', () => {
    caps.capability.mockImplementation((op: string) =>
      op === updateOp ? { enabled: false, reason } : { enabled: true },
    );
    render(<GroupDetailClient />);

    const edit = button('Edit');
    expect(edit.disabled).toBe(true);
    expect(edit.getAttribute('title')).toBe(reason);
    fireEvent.click(edit);
    expect(screen.queryByLabelText('Group name')).toBeNull();
  });
});
