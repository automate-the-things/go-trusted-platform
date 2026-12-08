// #2033 slice 3: the IDevID list page reads the capability gate. With the
// list op off the server reason shows in place of the table and the list is
// never requested; Issue IDevID follows POST /api/v1/idevid/generate, the
// route the issue flow of idevid-form.tsx requests first.
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const { toast } = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/hooks', () => ({ useIDevID: () => ({}) }));
vi.mock('@/components/features/devices/idevid-table', () => ({
  IDevIDTable: () => <div data-testid="idevid-table" />,
}));
vi.mock('@/components/features/devices/idevid-form', () => ({ IDevIDForm: () => null }));

import IDevIDPage from './page';

const listOp = 'GET /api/v1/idevid';
const issueOp = 'POST /api/v1/idevid/generate';
const reason = 'not-configured: idevid';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

const fetchMock = vi.fn();

describe('IDevIDPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    fetchMock.mockReset();
    fetchMock.mockImplementation(() =>
      Promise.resolve({ ok: true, json: () => Promise.resolve({ idevids: [], count: 0 }) }),
    );
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the reason in place of the table and lists nothing when the list op is off', async () => {
    offOnly(listOp);
    render(<IDevIDPage />);

    expect(screen.getByTestId('idevid-not-enabled').textContent).toContain(reason);
    expect(screen.queryByTestId('idevid-table')).toBeNull();
    await new Promise((r) => setTimeout(r, 0));
    expect(fetchMock).not.toHaveBeenCalledWith('/api/v1/idevid');
  });

  it('calls nothing while the capabilities load', async () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<IDevIDPage />);

    expect(screen.queryByTestId('idevid-not-enabled')).toBeNull();
    expect(screen.queryByTestId('idevid-table')).toBeNull();
    await new Promise((r) => setTimeout(r, 0));
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('withholds Issue IDevID while the issue op is off', () => {
    offOnly(issueOp);
    render(<IDevIDPage />);

    const issue = button('Issue IDevID');
    expect(issue.disabled).toBe(true);
    expect(issue.getAttribute('title')).toBe(reason);
  });

  it('offers every control when the server does', async () => {
    render(<IDevIDPage />);

    await waitFor(() => expect(screen.getByTestId('idevid-table')).toBeTruthy());
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/idevid');
    expect(screen.queryByTestId('idevid-not-enabled')).toBeNull();
    const issue = button('Issue IDevID');
    expect(issue.disabled).toBe(false);
    expect(issue.hasAttribute('title')).toBe(false);
  });
});
