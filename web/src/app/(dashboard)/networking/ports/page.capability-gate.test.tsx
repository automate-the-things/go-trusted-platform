// #2033 slice 5: the SDN ports page reads the capability gate. With the bridge
// or port list op off the server reason shows and nothing is read; Add follows
// the port create op, Enable/Disable the port state op, Delete and the bulk
// delete the port delete op.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PortsPage from './page';

const sdn = vi.hoisted(() => ({ listBridges: vi.fn(), listPorts: vi.fn(), addPort: vi.fn(), deletePort: vi.fn() }));
const data = {
  bridges: [{ id: 'br0' }],
  ports: [{ id: 'p1', config: { name: 'eth0' } }],
};

vi.mock('@/hooks', async () => {
  const { useEffect } = await import('react');
  return {
    useSDN: () => sdn,
    useApi: (
      fn: () => unknown,
      _deps: unknown[],
      opts?: { enabled?: boolean; onSuccess?: (d: unknown) => void },
    ) => {
      const off = opts?.enabled === false;
      if (!off) fn();
      const onSuccess = opts?.onSuccess;
      useEffect(() => {
        if (!off) onSuccess?.(data);
        // eslint-disable-next-line react-hooks/exhaustive-deps
      }, [off]);
      return off
        ? { data: undefined, isLoading: false, error: null, refetch: vi.fn() }
        : { data, isLoading: false, error: null, refetch: vi.fn() };
    },
  };
});

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/hooks/use-sdn-port-state', () => ({ useSDNPortState: () => ({ setPortState: vi.fn() }) }));
vi.mock('@/components/features/networking/sdn-port-auth-card', () => ({ SDNPortAuthCard: () => null }));
vi.mock('@/components/features/networking/sdn-port-state-card', () => ({ SDNPortStateCard: () => null }));

type Action = { label: string; onClick: (row: unknown) => void; disabled?: boolean; title?: string; op?: string };
type Column = { id?: string; cell?: (ctx: { row: { original: unknown } }) => React.ReactNode };

vi.mock('@/components/ui/data-table', () => ({
  createSelectColumn: () => ({ id: 'select' }),
  DataTable: ({ columns, data: rows, bulkActions }: { columns: Column[]; data: unknown[]; bulkActions?: Action[] }) => (
    <div>
      {rows.map((row, i) => (
        <div key={i}>{columns.find((c) => c.id === 'actions')?.cell?.({ row: { original: row } })}</div>
      ))}
      {bulkActions?.map((a) => (
        <button key={a.label} disabled={a.disabled} title={a.title} onClick={() => a.onClick(rows)}>
          bulk-{a.label}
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

const bridgesOp = 'GET /api/v1/sdn/bridges';
const listOp = 'GET /api/v1/sdn/bridges/{name}/ports';
const createOp = 'POST /api/v1/sdn/bridges/{name}/ports';
const deleteOp = 'DELETE /api/v1/sdn/bridges/{name}/ports/{port}';
const stateOp = 'PUT /api/v1/sdn/bridges/{name}/ports/{port}/state';
const reason = 'not-configured: sdn';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

function openAdd() {
  fireEvent.click(button('Add Port'));
  fireEvent.change(screen.getByLabelText('Name *'), { target: { value: 'eth1' } });
}

describe('SDN ports page capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    sdn.listBridges.mockReset();
    sdn.listBridges.mockResolvedValue({});
    sdn.listPorts.mockReset();
    sdn.listPorts.mockResolvedValue({});
    sdn.addPort.mockReset();
    sdn.addPort.mockResolvedValue({});
  });

  afterEach(() => {
    cleanup();
  });

  it.each([bridgesOp, listOp])('shows the reason and reads nothing when %s is off', (op) => {
    offOnly(op);
    render(<PortsPage />);

    expect(screen.getByTestId('ports-not-enabled').textContent).toContain(reason);
    expect(sdn.listBridges).not.toHaveBeenCalled();
    expect(sdn.listPorts).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<PortsPage />);

    expect(screen.queryByTestId('ports-not-enabled')).toBeNull();
    expect(sdn.listBridges).not.toHaveBeenCalled();
    expect(sdn.listPorts).not.toHaveBeenCalled();
  });

  it('withholds Add while the port create op is off', () => {
    offOnly(createOp);
    render(<PortsPage />);
    openAdd();

    const add = button('Add');
    expect(add.disabled).toBe(true);
    expect(add.getAttribute('title')).toBe(reason);
    expect(add.getAttribute('data-capability-op')).toBe(createOp);
    fireEvent.click(add);
    expect(sdn.addPort).not.toHaveBeenCalled();
  });

  it('gates the row actions on the port state and delete ops', () => {
    render(<PortsPage />);

    expect(button('Enable').getAttribute('data-row-op')).toBe(stateOp);
    expect(button('Delete').getAttribute('data-row-op')).toBe(deleteOp);
  });

  it('withholds the bulk delete while the delete op is off', () => {
    offOnly(deleteOp);
    render(<PortsPage />);

    const bulk = button('bulk-Delete');
    expect(bulk.disabled).toBe(true);
    expect(bulk.getAttribute('title')).toBe(reason);
  });

  it('reads the ports and offers every control when the server does', () => {
    render(<PortsPage />);

    expect(sdn.listBridges).toHaveBeenCalled();
    expect(sdn.listPorts).toHaveBeenCalledWith({ bridgeId: 'br0' });
    expect(screen.queryByTestId('ports-not-enabled')).toBeNull();
    expect(button('bulk-Delete').disabled).toBe(false);

    openAdd();
    const add = button('Add');
    expect(add.disabled).toBe(false);
    expect(add.hasAttribute('title')).toBe(false);
  });
});
