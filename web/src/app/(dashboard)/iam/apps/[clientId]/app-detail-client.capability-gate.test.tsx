// #2033 slice 4: the app detail page reads the capability gate. With the
// tenant app get op off the server reason shows and the app is never
// requested; Delete follows the tenant app delete op.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import AppDetailClient from './app-detail-client';

vi.mock('next/navigation', () => ({
  useParams: () => ({ clientId: 'app-1' }),
  usePathname: () => '/iam/apps/app-1',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => ({ tenantId: 't-1', isLoading: false }),
}));

const iam = { getApp: vi.fn(), deleteApp: vi.fn() };
const mutate = vi.fn();
vi.mock('@/hooks', () => ({
  useIAM: () => iam,
  useToast: () => ({ toast: vi.fn() }),
  useApi: (fn: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled === false) return { data: undefined, isLoading: false, error: null };
    fn();
    return { data: { name: 'example-app' }, isLoading: false, error: null };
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

const getOp = 'GET /api/v1/iam/tenants/{tenant}/apps/{id}';
const deleteOp = 'DELETE /api/v1/iam/tenants/{tenant}/apps/{id}';
const reason = 'not-configured: iam';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function deleteButton() {
  return screen.getByRole('button', { name: 'Delete' }) as HTMLButtonElement;
}

describe('AppDetailClient capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    iam.getApp.mockReset();
    iam.getApp.mockResolvedValue({});
    mutate.mockReset();
    vi.stubGlobal('confirm', vi.fn(() => true));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the reason and reads nothing when the get op is off', () => {
    offOnly(getOp);
    render(<AppDetailClient />);

    expect(screen.getByTestId('app-not-enabled').textContent).toContain(reason);
    expect(iam.getApp).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<AppDetailClient />);

    expect(screen.queryByTestId('app-not-enabled')).toBeNull();
    expect(iam.getApp).not.toHaveBeenCalled();
  });

  it('withholds Delete while the delete op is off', () => {
    offOnly(deleteOp);
    render(<AppDetailClient />);

    const del = deleteButton();
    expect(del.disabled).toBe(true);
    expect(del.getAttribute('title')).toBe(reason);
    expect(del.getAttribute('data-capability-op')).toBe(deleteOp);
    fireEvent.click(del);
    expect(mutate).not.toHaveBeenCalled();
  });

  it('reads the app and offers Delete when the server does', () => {
    render(<AppDetailClient />);

    expect(caps.capability).toHaveBeenCalledWith(getOp);
    expect(iam.getApp).toHaveBeenCalledWith('t-1', 'app-1');
    expect(screen.queryByTestId('app-not-enabled')).toBeNull();
    const del = deleteButton();
    expect(del.disabled).toBe(false);
    expect(del.hasAttribute('title')).toBe(false);
    fireEvent.click(del);
    expect(mutate).toHaveBeenCalledTimes(1);
  });
});
