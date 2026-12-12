// #2033 slice 6: the time series page gates on the three ops its SDK methods
// request (POST /api/v1/quicbaas/timeseries/query, /aggregate and /delete).
// The server serves none of them yet, so the page shows the shared "not
// enabled on this server" card; when it does, Run Query follows the op the
// query runs on and Delete Data the delete op.
import * as React from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import TimeSeriesPage from './page';

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const { ts, toast } = vi.hoisted(() => ({
  ts: { aggregate: vi.fn(), query: vi.fn(), deleteRange: vi.fn() },
  toast: vi.fn(),
}));
const client = { quicBaaSTimeSeries: ts };

vi.mock('@/hooks', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks')>()),
  usePlatformClient: () => client,
  useToast: () => ({ toast }),
}));

// The Radix menu's portal does not settle in jsdom, so row menus render inline.
vi.mock('@/components/ui/dropdown-menu', async (importOriginal) => {
  const Pass = ({ children }: { children?: React.ReactNode }) => <>{children}</>;
  const Item = ({
    children,
    onClick,
    disabled,
    title,
  }: {
    children?: React.ReactNode;
    onClick?: () => void;
    disabled?: boolean;
    title?: string;
  }) => (
    // #2033: like the real item, a disabled one still runs its onClick, so
    // the page's own re-check is what keeps a refused item from sending.
    <div role="menuitem" onClick={onClick} aria-disabled={disabled ? 'true' : 'false'} title={title}>
      {children}
    </div>
  );
  return {
    ...(await importOriginal<typeof import('@/components/ui/dropdown-menu')>()),
    DropdownMenu: Pass,
    DropdownMenuTrigger: Pass,
    DropdownMenuContent: Pass,
    DropdownMenuItem: Item,
  };
});

const queryOp = 'POST /api/v1/quicbaas/timeseries/query';
const aggregateOp = 'POST /api/v1/quicbaas/timeseries/aggregate';
const deleteOp = 'POST /api/v1/quicbaas/timeseries/delete';
const reason = 'not offered by this server';

function off(...ops: string[]) {
  caps.capability.mockImplementation((op: string) =>
    ops.includes(op) ? { enabled: false, reason } : { enabled: true },
  );
}

function rowFor(name: string): HTMLElement {
  const row = screen.queryAllByText(name).map((el) => el.closest('tr')).find((tr) => tr !== null);
  if (!row) throw new Error(`no table row for ${name}`);
  return row;
}

// The service lists no metrics (#2033), so a row exists only once the
// operator has queried the metric; query it and close the dialog.
async function queryMetric(name: string) {
  ts.aggregate.mockResolvedValue({ data: { results: [], executionTimeMs: 1 } });
  fireEvent.click(screen.getByRole('button', { name: /Query Data/ }));
  fireEvent.change(await screen.findByLabelText('Metric Name'), { target: { value: name } });
  fireEvent.click(screen.getByRole('button', { name: 'Run Query' }));
  await waitFor(() => rowFor(name));
  fireEvent.click(screen.getByRole('button', { name: 'Close' }));
  await waitFor(() => expect(screen.queryByLabelText('Metric Name')).toBeNull());
}

describe('TimeSeriesPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    for (const fn of Object.values(ts)) fn.mockReset();
    toast.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('shows the not-enabled state when the server offers neither read', () => {
    off(queryOp, aggregateOp, deleteOp);
    render(<TimeSeriesPage />);

    const card = screen.getByTestId('timeseries-not-enabled');
    expect(card.textContent).toContain('not enabled on this server');
    expect(card.textContent).toContain(reason);
    expect(screen.queryByText('Metrics are not listed')).toBeNull();
    expect(screen.queryByRole('button', { name: /Query Data/ })).toBeNull();
  });

  // Tenant 16:39Z ruling 3: gated off, the page offers nothing that could
  // report a success, and makes no time series call.
  it('shows no success toast and calls nothing when the answer lacks its routes', () => {
    off(queryOp, aggregateOp, deleteOp);
    render(<TimeSeriesPage />);

    expect(screen.getByTestId('timeseries-not-enabled')).toBeTruthy();
    expect(screen.queryAllByRole('button')).toEqual([]);
    expect(toast).not.toHaveBeenCalled();
    for (const fn of Object.values(ts)) expect(fn).not.toHaveBeenCalled();
  });

  it('shows nothing of the page while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<TimeSeriesPage />);

    expect(screen.queryByTestId('timeseries-not-enabled')).toBeNull();
    expect(screen.queryByText('Metrics are not listed')).toBeNull();
  });

  it('withholds Delete Data while the delete op is off', async () => {
    off(deleteOp);
    render(<TimeSeriesPage />);
    await queryMetric('cpu.usage');

    const del = within(rowFor('cpu.usage')).getByRole('menuitem', { name: /Delete Data/ });
    expect(del.getAttribute('aria-disabled')).toBe('true');
    expect(del.getAttribute('title')).toBe(reason);
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    fireEvent.click(del);
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(ts.deleteRange).not.toHaveBeenCalled();
    confirmSpy.mockRestore();
  });

  it('withholds Run Query while the aggregate op it runs on is off', async () => {
    off(aggregateOp);
    render(<TimeSeriesPage />);
    fireEvent.click(screen.getByRole('button', { name: /Query Data/ }));

    const run = (await screen.findByRole('button', { name: 'Run Query' })) as HTMLButtonElement;
    expect(run.disabled).toBe(true);
    expect(run.getAttribute('title')).toBe(reason);
  });

  it('offers every control when the server does', async () => {
    render(<TimeSeriesPage />);
    await queryMetric('cpu.usage');

    const del = within(rowFor('cpu.usage')).getByRole('menuitem', { name: /Delete Data/ });
    expect(del.getAttribute('aria-disabled')).toBe('false');
    fireEvent.click(screen.getByRole('button', { name: /Query Data/ }));
    const run = (await screen.findByRole('button', { name: 'Run Query' })) as HTMLButtonElement;
    expect(run.disabled).toBe(false);
    expect(run.hasAttribute('title')).toBe(false);
  });
});
