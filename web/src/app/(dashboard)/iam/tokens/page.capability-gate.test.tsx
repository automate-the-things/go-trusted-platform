// #2033 slice 4: the API credentials page reads the capability gate. With the
// tenant app list op off the server reason shows and nothing is listed;
// Register follows the app create op, Rotate Secret the rotate op, Delete
// and the bulk delete the app delete op.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import TokensPage from './page';

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => ({ tenantId: 't-1', isLoading: false }),
}));

const iam = { listApps: vi.fn(), registerApp: vi.fn(), deleteApp: vi.fn(), rotateAppSecret: vi.fn() };
const mutate = vi.fn();
vi.mock('@/hooks', () => ({
  useIAM: () => iam,
  useToast: () => ({ toast: vi.fn() }),
  useApi: (fn: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled === false) {
      return { data: undefined, isLoading: false, error: null, refetch: vi.fn() };
    }
    fn();
    return {
      data: { apps: [{ clientId: 'app-1', name: 'example-app', grantTypes: [] }] },
      isLoading: false,
      error: null,
      refetch: vi.fn(),
    };
  },
  useMutation: () => ({ mutate, isLoading: false }),
}));

type Action = { label: string; onClick: (row: unknown) => void; disabled?: boolean; title?: string; op?: string };
type Column = { id?: string; cell?: (ctx: { row: { original: unknown } }) => React.ReactNode };

vi.mock('@/components/ui/data-table', () => ({
  createSelectColumn: () => ({ id: 'select' }),
  DataTable: ({ columns, data, bulkActions }: { columns: Column[]; data: unknown[]; bulkActions?: Action[] }) => (
    <div>
      {data.map((row, i) => (
        <div key={i}>{columns.find((c) => c.id === 'actions')?.cell?.({ row: { original: row } })}</div>
      ))}
      {bulkActions?.map((a) => (
        <button key={a.label} disabled={a.disabled} title={a.title} onClick={() => a.onClick(data)}>
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

vi.mock('@/components/ui/data-table-row-actions', () => ({
  DataTableRowActions: ({ row, actions }: { row: unknown; actions: Action[] }) => (
    <div>
      {actions.map((a) => (
        <button key={a.label} data-row-op={a.op} onClick={() => a.onClick(row)}>
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const listOp = 'GET /api/v1/iam/tenants/{tenant}/apps';
const createOp = 'POST /api/v1/iam/tenants/{tenant}/apps';
const deleteOp = 'DELETE /api/v1/iam/tenants/{tenant}/apps/{id}';
const rotateOp = 'POST /api/v1/iam/tenants/{tenant}/apps/{id}/rotate';
const reason = 'not-configured: iam';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

function openRegister() {
  fireEvent.click(button('Register Application'));
  fireEvent.change(screen.getByLabelText('Application Name'), { target: { value: 'ci-bot' } });
}

describe('TokensPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    iam.listApps.mockReset();
    iam.listApps.mockResolvedValue({});
    iam.deleteApp.mockReset();
    mutate.mockReset();
    vi.stubGlobal('confirm', vi.fn(() => true));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the reason and lists nothing when the list op is off', () => {
    offOnly(listOp);
    render(<TokensPage />);

    expect(screen.getByTestId('tokens-not-enabled').textContent).toContain(reason);
    expect(iam.listApps).not.toHaveBeenCalled();
  });

  it('lists nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<TokensPage />);

    expect(screen.queryByTestId('tokens-not-enabled')).toBeNull();
    expect(iam.listApps).not.toHaveBeenCalled();
  });

  it('withholds Register while the create op is off', () => {
    offOnly(createOp);
    render(<TokensPage />);
    openRegister();

    const register = button('Register');
    expect(register.disabled).toBe(true);
    expect(register.getAttribute('title')).toBe(reason);
    expect(register.getAttribute('data-capability-op')).toBe(createOp);
    fireEvent.click(register);
    expect(mutate).not.toHaveBeenCalled();
  });

  it('gates the row actions on the rotate and delete ops', () => {
    render(<TokensPage />);

    expect(button('Rotate Secret').getAttribute('data-row-op')).toBe(rotateOp);
    expect(button('Delete').getAttribute('data-row-op')).toBe(deleteOp);
  });

  it('withholds the bulk delete while the delete op is off', () => {
    offOnly(deleteOp);
    render(<TokensPage />);

    const bulk = button('Delete selected');
    expect(bulk.disabled).toBe(true);
    expect(bulk.getAttribute('title')).toBe(reason);
  });

  it('lists the apps and offers every control when the server does', () => {
    render(<TokensPage />);

    expect(caps.capability).toHaveBeenCalledWith(listOp);
    expect(iam.listApps).toHaveBeenCalledWith({ tenantId: 't-1' });
    expect(screen.queryByTestId('tokens-not-enabled')).toBeNull();
    expect(button('Delete selected').disabled).toBe(false);

    openRegister();
    const register = button('Register');
    expect(register.disabled).toBe(false);
    fireEvent.click(register);
    expect(mutate).toHaveBeenCalledTimes(1);
  });
});
